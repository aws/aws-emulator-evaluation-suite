"""lambda-expression-beyond-twenty-parameters-rejected-nineteen-arguments-delivered-typed."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-expression-beyond-twenty-parameters-rejected-nineteen-arguments-delivered-typed"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 3

# The connector labels its one series with the JSON of the arguments it was handed, so the
# label shows each argument's position and JSON type as CloudWatch delivered it.
_CONNECTOR = '''
import json


def handler(event, context):
    req = event["GetMetricDataRequest"]
    start, end, period = int(req["StartTime"]), int(req["EndTime"]), int(req["Period"])
    stamps = list(range(start, end, period))
    return {"MetricDataResults": [{
        "Label": json.dumps(req.get("Arguments"), separators=(",", ":")),
        "Timestamps": stamps,
        "Values": [7.0] * len(stamps),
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
    role = ctx.unique_name("sim2real-xsvc-cwargs-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-cwargs-")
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


def _query(cw, fn, args, start, end):
    """One LAMBDA() query: (series tuples, None), or (None, (code, message)) when refused."""
    rendered = ", ".join(json.dumps(a) for a in args)
    try:
        results = cw.get_metric_data(
            MetricDataQueries=[{"Id": "a1", "Expression": f'LAMBDA("{fn}", {rendered})',
                                "Period": _STEP, "ReturnData": True}],
            StartTime=start, EndTime=end, ScanBy="TimestampAscending",
        )["MetricDataResults"]
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    return [(r.get("Label"), r.get("StatusCode"),
             [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])))
            for r in results], None


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """LAMBDA() takes at most 20 parameters, the function name among them: 19 strings, numbers and
    Booleans after the name reach the connector in order, numbers as doubles; a 20th refuses.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")
    fn = _create_connector(ctx, iam, lam, logs)

    first = int(time.time()) // _STEP * _STEP - _STEP * (_SLOTS + 3)
    start = datetime.fromtimestamp(first, timezone.utc)
    end = datetime.fromtimestamp(first + _STEP * _SLOTS, timezone.utc)
    grid = [first + i * _STEP for i in range(_SLOTS)]
    marker = ctx.unique_name("arg")
    nineteen = [marker, True, 3.25, False, 42] + [f"p{i}" for i in range(14)]
    # Every number reaches the connector as a double: the integer 42 arrives as 42.0.
    delivered = [marker, True, 3.25, False, 42.0] + nineteen[5:]
    served = ([(json.dumps(delivered, separators=(",", ":")), "Complete", grid, [7.0] * _SLOTS)],
              None)

    # The data-source grant can take a moment to reach CloudWatch: poll the case at the limit.
    got = None
    for attempt in range(8):
        got = _query(cw, fn, nineteen, start, end)
        if got == served:
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == served, f"19 arguments: expected {served!r}, got {got!r}"

    refused = _query(cw, fn, nineteen + ["p14"], start, end)
    limit = (None, ("ValidationError",
                    "Error in expression 'a1': A maximum of 20 parameters are allowed for LAMBDA()"))
    assert refused == limit, f"20 arguments: expected {limit!r}, got {refused!r}"

    again = _query(cw, fn, nineteen, start, end)
    assert again == served, f"19 arguments after the refusal: expected {served!r}, got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
