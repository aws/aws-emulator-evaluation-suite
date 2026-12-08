"""lambda-connector-error-answers-become-forbidden-and-internal-error-series-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-connector-error-answers-become-forbidden-and-internal-error-series-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 4

# The connector picks its answer from its first LAMBDA() argument; the data answer labels its
# series with the event it was handed, so the series proves what CloudWatch sent.
_CONNECTOR = '''
def handler(event, context):
    req = event.get("GetMetricDataRequest") or {}
    args = req.get("Arguments") or []
    mode = args[0] if args else ""
    if mode == "forbidden":
        return {"Error": {"Code": "Forbidden", "Value": "connector refuses this caller"}}
    if mode == "upstream":
        return {"Error": {"Code": "UpstreamUnreachable", "Value": "connector backend is down"}}
    if mode == "throttled":
        return {"Error": {"Code": "Throttling", "Value": "connector backend sheds load"}}
    if mode == "validation":
        return {"Error": {"Code": "Validation", "Value": "connector argument is malformed"}}
    start, end, period = int(req["StartTime"]), int(req["EndTime"]), int(req["Period"])
    stamps = list(range(start, end, period))
    label = "|".join([str(event.get("EventType")), str(start), str(end), str(period)] + args[1:])
    return {"MetricDataResults": [{
        "StatusCode": "Complete",
        "Label": label,
        "Timestamps": stamps,
        "Values": [float(i + 1) for i in range(len(stamps))],
    }]}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` whose failure raises, except on the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise otherwise."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _connector_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("connector.py", _CONNECTOR)
    return buf.getvalue()


def _create_connector(ctx, iam, lam, logs) -> str:
    role = ctx.unique_name("sim2real-xsvc-cwconn-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-cwconn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _connector_zip()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="connector.handler",
                Role=role_arn, Code={"ZipFile": code}, Timeout=5,
                Tags={"sim2real": CHECK, "cloudwatch:datasource": "custom"},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("the new execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    sid = "cloudwatch-metrics-data-source"
    lam.add_permission(
        FunctionName=name, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com", SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=name, StatementId=sid),
                             "ResourceNotFoundException"))
    return name


def _ask(cw, fn, args, start, end):
    """One LAMBDA() query: (series tuples, None), or (None, (code, message)) when refused.

    A series' Messages come back in no documented order, so they are sorted.
    """
    quoted = ", ".join(f'"{a}"' for a in args)
    try:
        results = cw.get_metric_data(
            MetricDataQueries=[{"Id": "c1", "Expression": f'LAMBDA("{fn}", {quoted})',
                                "Period": _STEP, "ReturnData": True}],
            StartTime=start, EndTime=end, ScanBy="TimestampAscending",
        )["MetricDataResults"]
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    return [
        (r.get("Label"), r.get("StatusCode"),
         [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])),
         sorted((m.get("Code"), m.get("Value")) for m in r.get("Messages", [])))
        for r in results
    ], None


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A connector's Error answer yields one empty series, Forbidden for code Forbidden and
    InternalError for each of two other codes, and code Validation refuses the whole
    GetMetricData call, while the connector's data answer is served as computed from its event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")
    fn = _create_connector(ctx, iam, lam, logs)

    first = int(time.time()) // _STEP * _STEP - _STEP * (_SLOTS + 3)
    last = first + _STEP * _SLOTS
    start = datetime.fromtimestamp(first, timezone.utc)
    end = datetime.fromtimestamp(last, timezone.utc)
    tag = ctx.unique_name("q")
    grid = [first + i * _STEP for i in range(_SLOTS)]
    served = [(f"GetMetricData|{first}|{last}|{_STEP}|{tag}", "Complete", grid,
               [float(i + 1) for i in range(_SLOTS)], [])]

    # The data-source grant can take a moment to reach CloudWatch: poll the data answer.
    got = None
    for attempt in range(8):
        got = _ask(cw, fn, ["data", tag], start, end)
        if got == (served, None):
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == (served, None), f"data answer: expected {(served, None)!r}, got {got!r}"

    forbidden = _ask(cw, fn, ["forbidden", tag], start, end)
    want_forbidden = ([("c1", "Forbidden", [], [], sorted([
        ("Lambda", "The Lambda function returned StatusCode 'Forbidden'"),
        ("Forbidden", "connector refuses this caller")]))], None)
    assert forbidden == want_forbidden, (
        f"Forbidden error: expected {want_forbidden!r}, got {forbidden!r}")

    generic = {"upstream": ("UpstreamUnreachable", "connector backend is down"),
               "throttled": ("Throttling", "connector backend sheds load")}
    for mode, (code, value) in generic.items():
        answer = _ask(cw, fn, [mode, tag], start, end)
        want_generic = ([("c1", "InternalError", [], [], sorted([
            ("Lambda", "The Lambda function returned StatusCode 'InternalError'"),
            (code, value)]))], None)
        assert answer == want_generic, (
            f"generic error code {code}: expected {want_generic!r}, got {answer!r}")

    validation = _ask(cw, fn, ["validation", tag], start, end)
    want_validation = (None, ("ValidationError",
                              "Error in expression 'c1': connector argument is malformed"))
    assert validation == want_validation, (
        f"Validation error code: expected {want_validation!r}, got {validation!r}")

    again = _ask(cw, fn, ["data", tag], start, end)
    assert again == (served, None), (
        f"the data answer after the error answers: expected {(served, None)!r}, got {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
