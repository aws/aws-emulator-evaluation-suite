"""lambda-expression-line-feed-in-argument-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-expression-line-feed-in-argument-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 2

# The connector labels its one series with the JSON text of the arguments it was handed, so the
# label shows exactly what reached it.
_SOURCE = '''
import json


def handler(event, context):
    if event.get("EventType") != "GetMetricData":
        return {"Error": {"Code": "Validation", "Value": "GetMetricData only"}}
    ask = event["GetMetricDataRequest"]
    first, last, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    stamps = list(range(first, last, step))
    return {"MetricDataResults": [{
        "StatusCode": "Complete",
        "Label": json.dumps(ask["Arguments"]),
        "Timestamps": stamps,
        "Values": [float(len(ask["Arguments"]))] * len(stamps),
    }]}
'''


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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


def _bundle():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("source.py", _SOURCE)
    return raw.getvalue()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetMetricData refuses a LAMBDA() expression whose string argument holds a line feed as
    invalid syntax, while the same argument with a space reaches the connector intact, before and
    after the refusal.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")

    role = ctx.unique_name("sim2real-xsvc-cwlf-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-cwlf-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="source.handler", Code={"ZipFile": _bundle()},
                Timeout=8, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda; nothing else is retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    sid = "cw-datasource"
    lam.add_permission(FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
                       Principal="lambda.datasource.cloudwatch.amazonaws.com",
                       SourceAccount=ctx.account)
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId=sid),
                             "ResourceNotFoundException"))

    top = int(time.time()) // _STEP * _STEP - 2 * _STEP
    first_s = top - _SLOTS * _STEP
    stamps = [first_s + n * _STEP for n in range(_SLOTS)]
    head, tail = ctx.unique_name("north"), "south"

    def ask(expression):
        return [
            (r["Id"], r.get("Label"), r.get("StatusCode"),
             [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])))
            for r in cw.get_metric_data(
                MetricDataQueries=[{"Id": "echo", "Expression": expression, "Period": _STEP,
                                    "ReturnData": True}],
                StartTime=datetime.fromtimestamp(first_s, timezone.utc),
                EndTime=datetime.fromtimestamp(top, timezone.utc), ScanBy="TimestampAscending",
            )["MetricDataResults"]
        ]

    plain = [("echo", json.dumps([f"{head} {tail}", "keep"]), "Complete", stamps, [2.0, 2.0])]
    got = None
    # The new resource-policy statement takes a moment to reach CloudWatch.
    for attempt in range(8):
        got = ask(f'LAMBDA("{fn}", "{head} {tail}", "keep")')
        if got == plain:
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == plain, f"argument with a space: expected {plain!r}, got {got!r}"

    try:
        answer = ask(f'LAMBDA("{fn}", "{head}\n{tail}", "keep")')
        refused = ("served", answer)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert refused == ("ValidationError", "Error in expression 'echo': Invalid syntax"), (
        f"a line feed inside a LAMBDA() argument answered {refused!r}"
    )

    again = ask(f'LAMBDA("{fn}", "{head} {tail}", "keep")')
    assert again == plain, f"after the refusal the spaced argument returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
