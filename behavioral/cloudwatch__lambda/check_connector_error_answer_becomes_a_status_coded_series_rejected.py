"""connector-error-answer-becomes-a-status-coded-series-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connector-error-answer-becomes-a-status-coded-series-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 4
_ROLE_BUDGET_S = 90.0

# Arguments[0] picks the answer: "series" returns data, anything else is returned as
# Error.Code with Arguments[1] as Error.Value.
_SOURCE = '''
def handler(event, context):
    ask = event["GetMetricDataRequest"]
    mode, detail = ask["Arguments"][0], ask["Arguments"][1]
    if mode != "series":
        return {"Error": {"Code": mode, "Value": detail}}
    first, last, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    stamps = list(range(first, last, step))
    return {"MetricDataResults": [{"StatusCode": "Complete", "Label": detail,
                                   "Timestamps": stamps,
                                   "Values": [float(len(detail) * n) for n in range(1, len(stamps) + 1)]}]}
'''


def _teardown(undo, *gone_codes):
    """Run ``undo``; return quietly only when AWS says the resource is already gone."""

    def _undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=150.0):
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise past ``budget_s``."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as err:
                if err.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _archive():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as bundle:
        bundle.writestr("source.py", _SOURCE)
    return raw.getvalue()


def _connector(ctx, iam, lam, logs):
    role = ctx.unique_name("sim2real-xsvc-cwerr-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    logging_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=logging_arn)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=logging_arn),
                             "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-cwerr-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stop = time.monotonic() + _ROLE_BUDGET_S
    pause = 1.0
    while True:
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="source.handler", Code={"ZipFile": _archive()},
                                Timeout=5, Tags={"sim2real": CHECK})
            break
        except ClientError as err:
            # Lambda refuses a role IAM created moments ago until it becomes assumable.
            if err.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > stop:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    lam.add_permission(FunctionName=fn, StatementId="metrics-data-source",
                       Action="lambda:InvokeFunction",
                       Principal="lambda.datasource.cloudwatch.amazonaws.com",
                       SourceAccount=ctx.account)
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="metrics-data-source"),
        "ResourceNotFoundException"))
    return fn


def _ask(cw, fn, mode, detail, start, end):
    results = cw.get_metric_data(
        MetricDataQueries=[{"Id": "src", "Period": _STEP, "ReturnData": True,
                            "Expression": f'LAMBDA("{fn}", "{mode}", "{detail}")'}],
        StartTime=start, EndTime=end, ScanBy="TimestampAscending")["MetricDataResults"]
    return [(r.get("Label"), r.get("StatusCode"),
             [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])),
             [(m.get("Code"), m.get("Value")) for m in r.get("Messages", [])]) for r in results]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A connector's Error answer reaches the GetMetricData caller by its code: Validation refuses
    the request with the connector's text, Forbidden yields a Forbidden series and any other code
    an InternalError series, each with no data and both messages.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")
    fn = _connector(ctx, iam, lam, logs)

    base = int(time.time()) // _STEP * _STEP - _STEP * (_SLOTS + 3)
    start = datetime.fromtimestamp(base, timezone.utc)
    end = datetime.fromtimestamp(base + _STEP * _SLOTS, timezone.utc)
    label = ctx.unique_name("lbl")
    grid = [base + i * _STEP for i in range(_SLOTS)]
    control = [(label, "Complete", grid, [float(len(label) * n) for n in range(1, _SLOTS + 1)], [])]

    # The resource policy reaches CloudWatch shortly after AddPermission; poll the good series.
    served = None
    for attempt in range(8):
        served = _ask(cw, fn, "series", label, start, end)
        if served == control:
            break
        time.sleep(min(2 ** attempt, 8))
    assert served == control, f"connector series: expected {control!r}, got {served!r}"

    forbidden = _ask(cw, fn, "Forbidden", "upstream denied the read", start, end)
    want_forbidden = [("src", "Forbidden", [], [], [
        ("Forbidden", "upstream denied the read"),
        ("Lambda", "The Lambda function returned StatusCode 'Forbidden'")])]
    assert forbidden == want_forbidden, (
        f"Forbidden answer: expected {want_forbidden!r}, got {forbidden!r}")

    # Any code other than Validation or Forbidden is taken as a generic internal error.
    custom = _ask(cw, fn, "UpstreamUnreachable", "no route to the store", start, end)
    want_custom = [("src", "InternalError", [], [], [
        ("UpstreamUnreachable", "no route to the store"),
        ("Lambda", "The Lambda function returned StatusCode 'InternalError'")])]
    assert custom == want_custom, f"custom code answer: expected {want_custom!r}, got {custom!r}"

    refused = None
    try:
        _ask(cw, fn, "Validation", "argument two is not a selector", start, end)
    except ClientError as err:
        refused = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    want_refused = ("ValidationError", "Error in expression 'src': argument two is not a selector")
    assert refused == want_refused, (
        f"Validation answer: expected GetMetricData to refuse with {want_refused!r}, got {refused!r}")

    again = _ask(cw, fn, "series", label, start, end)
    assert again == control, f"the connector stopped serving after the errors: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
