"""lambda-expression-wildcard-qualifier-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-expression-wildcard-qualifier-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 3
_ALIAS = "current"
_PRINCIPAL = "lambda.datasource.cloudwatch.amazonaws.com"

# The connector counts the slots it was asked for and labels the series with its argument.
_SOURCE = '''
def handler(event, context):
    if event.get("EventType") != "GetMetricData":
        return {"Error": {"Code": "Validation", "Value": "GetMetricData only"}}
    ask = event["GetMetricDataRequest"]
    first, last, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    stamps = list(range(first, last, step))
    return {"MetricDataResults": [{
        "StatusCode": "Complete",
        "Label": "tally-" + str(ask["Arguments"][0]),
        "Timestamps": stamps,
        "Values": [float(n) for n in range(len(stamps))],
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """LAMBDA() refuses * in place of a function version or alias, while the same function by
    its alias or its bare name, both granted to the data source, serves its series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")

    role = ctx.unique_name("sim2real-xsvc-cwwc-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-cwwc-")[:64]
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
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=_ALIAS),
                             "ResourceNotFoundException"))
    for qualifier in (None, _ALIAS):
        sid = f"cw-datasource-{qualifier or 'bare'}"
        scope = {"Qualifier": qualifier} if qualifier else {}
        lam.add_permission(FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
                           Principal=_PRINCIPAL, SourceAccount=ctx.account, **scope)
        ctx.on_cleanup(_teardown(
            lambda sid=sid, scope=scope: lam.remove_permission(
                FunctionName=fn, StatementId=sid, **scope),
            "ResourceNotFoundException"))

    top = int(time.time()) // _STEP * _STEP - 2 * _STEP
    first_s = top - _SLOTS * _STEP
    stamps = [first_s + n * _STEP for n in range(_SLOTS)]
    word = ctx.unique_name("t")

    def ask(target):
        return cw.get_metric_data(
            MetricDataQueries=[{"Id": "tally", "Expression": f'LAMBDA("{target}", "{word}")',
                                "Period": _STEP, "ReturnData": True}],
            StartTime=datetime.fromtimestamp(first_s, timezone.utc),
            EndTime=datetime.fromtimestamp(top, timezone.utc), ScanBy="TimestampAscending",
        )["MetricDataResults"]

    def flat(results):
        return [(r.get("Label"), r.get("StatusCode"),
                 [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])))
                for r in results]

    served = [(f"tally-{word}", "Complete", stamps, [float(n) for n in range(_SLOTS)])]
    got = None
    # The new resource-policy statement takes a moment to reach CloudWatch.
    for attempt in range(8):
        got = flat(ask(f"{fn}:{_ALIAS}"))
        if got == served:
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == served, f"alias-qualified connector: expected {served!r}, got {got!r}"

    refused = _refusal(lambda: ask(f"{fn}:*"))
    assert refused == (
        "ValidationError", "Error in expression 'tally': The Lambda function name is not valid"), (
        f"LAMBDA() with a * qualifier answered {refused!r}"
    )

    again = flat(ask(f"{fn}:{_ALIAS}"))
    assert again == served, f"after the refusal the alias served {again!r}, expected {served!r}"
    bare = flat(ask(fn))
    assert bare == served, f"the bare function name served {bare!r}, expected {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
