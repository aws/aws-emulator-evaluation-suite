"""lambda-data-source-without-datasource-principal-permission-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-data-source-without-datasource-principal-permission-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_PERIOD = 300
_POINTS = 3

# The connector answers GetMetricData with one series: the label is its first argument, the
# values are its second argument times 1..n on the requested grid, plus one point off the grid.
_CONNECTOR = '''
def handler(event, context):
    if event.get("EventType") != "GetMetricData":
        return {"Error": {"Code": "Validation", "Value": "only GetMetricData is served"}}
    req = event["GetMetricDataRequest"]
    start, end, period = int(req["StartTime"]), int(req["EndTime"]), int(req["Period"])
    label, scale = req["Arguments"][0], float(req["Arguments"][1])
    stamps = list(range(start, end, period))
    values = [scale * (i + 1) for i in range(len(stamps))]
    stamps.append(start + period // 2)
    values.append(-1.0)
    return {"MetricDataResults": [
        {"StatusCode": "Complete", "Label": label, "Timestamps": stamps, "Values": values}
    ]}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("connector.py", source)
    return buf.getvalue()


def _make_role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-cwds-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic),
                             "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, logs, role_arn, name):
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="connector.handler", Code={"ZipFile": _zip(_CONNECTOR)},
                Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _grant_datasource(ctx, lam, name):
    sid = "cloudwatch-data-source"
    lam.add_permission(
        FunctionName=name, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com", SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=name, StatementId=sid),
                             "ResourceNotFoundException"))


def _query(cw, fn, label, scale, start, end):
    return cw.get_metric_data(
        MetricDataQueries=[{
            "Id": "q1",
            "Expression": f'LAMBDA("{fn}", "{label}", {scale})',
            "Period": _PERIOD,
            "ReturnData": True,
        }],
        StartTime=start, EndTime=end, ScanBy="TimestampAscending",
    )["MetricDataResults"]


def _series(results):
    return [
        (r.get("Label"), r.get("StatusCode"), [int(t.timestamp()) for t in r.get("Timestamps", [])],
         list(r.get("Values", [])), [(m.get("Code"), m.get("Value")) for m in r.get("Messages", [])])
        for r in results
    ]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """GetMetricData serves a LAMBDA() series only from a function that lets CloudWatch's data
    source principal invoke it: on the grid the function computed, its off-grid point dropped.
    The same expression on a function without that permission returns no data until it is granted.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")
    role_arn = _make_role(ctx, iam)
    granted = ctx.unique_name("sim2real-xsvc-cwds-ok-")
    withheld = ctx.unique_name("sim2real-xsvc-cwds-no-")
    _make_function(ctx, lam, logs, role_arn, granted)
    _make_function(ctx, lam, logs, role_arn, withheld)
    _grant_datasource(ctx, lam, granted)

    now = int(time.time()) // _PERIOD * _PERIOD
    start_s = now - _PERIOD * (_POINTS + 2)
    end_s = start_s + _PERIOD * _POINTS
    start = datetime.fromtimestamp(start_s, timezone.utc)
    end = datetime.fromtimestamp(end_s, timezone.utc)
    label = ctx.unique_name("series-")
    grid = [start_s + i * _PERIOD for i in range(_POINTS)]
    dropped = [("Lambda", "One or more data points were dropped from the time series returned by "
                "the Lambda function as not aligned with request range and period")]
    expected = [(label, "Complete", grid, [2.5 * (i + 1) for i in range(_POINTS)], dropped)]

    # The resource policy can take a moment to reach CloudWatch; poll the granted series.
    got = None
    for attempt in range(8):
        got = _series(_query(cw, granted, label, 2.5, start, end))
        if got == expected:
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == expected, f"granted connector: expected {expected!r}, got {got!r}"

    denied = _series(_query(cw, withheld, label, 2.5, start, end))
    assert len(denied) == 1, f"withheld connector returned {len(denied)} series: {denied!r}"
    assert denied[0][1] != "Complete" and denied[0][2] == [] and denied[0][3] == [], (
        f"a connector CloudWatch may not invoke still served data: {denied!r}"
    )
    policy = None
    try:
        lam.get_policy(FunctionName=withheld)
    except ClientError as exc:
        policy = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert policy == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the ungranted function's GetPolicy answered {policy!r} instead of no policy"
    )
    refusal = [("Forbidden", "Access denied when getting data. Check that the Lambda function "
                "exists and it has a policy to authorize your access")]
    assert denied == [(None, "Forbidden", [], [], refusal)], (
        f"withheld connector: expected one unlabelled Forbidden series, got {denied!r}"
    )

    _grant_datasource(ctx, lam, withheld)
    restored = None
    for attempt in range(8):
        restored = _series(_query(cw, withheld, label, 2.5, start, end))
        if restored == expected:
            break
        time.sleep(min(2 ** attempt, 8))
    assert restored == expected, f"after the grant: expected {expected!r}, got {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
