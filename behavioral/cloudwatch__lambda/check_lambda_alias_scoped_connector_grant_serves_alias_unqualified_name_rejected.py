"""lambda-alias-scoped-connector-grant-serves-alias-unqualified-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-alias-scoped-connector-grant-serves-alias-unqualified-name-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 4
_ALIAS = "serving"
_PRINCIPAL = "lambda.datasource.cloudwatch.amazonaws.com"

# Each build of the connector stamps its own revision word into the label and its own slope into
# the values, so a series names the code that produced it.
_SOURCE = '''
REVISION = "{revision}"
SLOPE = {slope}


def handler(event, context):
    if event.get("EventType") != "GetMetricData":
        return {{"Error": {{"Code": "Validation", "Value": "GetMetricData only"}}}}
    ask = event["GetMetricDataRequest"]
    first, last, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    stamps = list(range(first, last, step))
    return {{"MetricDataResults": [{{
        "StatusCode": "Complete",
        "Label": REVISION + ":" + str(ask["Arguments"][0]),
        "Timestamps": stamps,
        "Values": [SLOPE * (n + 1) for n in range(len(stamps))],
    }}]}}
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


def _bundle(revision, slope):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("source.py", _SOURCE.format(revision=revision, slope=slope))
    return raw.getvalue()


def _role(ctx, iam):
    """An execution role Lambda can assume, with no permissions of its own."""
    name = ctx.unique_name("sim2real-xsvc-cwal-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _series(cw, target, word, first, last):
    """GetMetricData for one LAMBDA() query, reduced to comparable tuples."""
    answer = cw.get_metric_data(
        MetricDataQueries=[{"Id": "conn", "Expression": f'LAMBDA("{target}", "{word}")',
                            "Period": _STEP, "ReturnData": True}],
        StartTime=first, EndTime=last, ScanBy="TimestampAscending",
    )["MetricDataResults"]
    return [(r.get("Label"), r.get("StatusCode"),
             [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])),
             [(m.get("Code"), m.get("Value")) for m in r.get("Messages", [])]) for r in answer]


def _settle(read, want):
    """Re-read until ``want`` comes back: a new resource-policy statement takes a moment to apply."""
    got = None
    for attempt in range(8):
        got = read()
        if got == want:
            return got
        time.sleep(min(2 ** attempt, 8))
    return got


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A connector grant scoped to an alias lets LAMBDA("fn:alias") serve the aliased version's
    series, while LAMBDA("fn") is refused as Forbidden until the unqualified function is granted,
    and then serves the latest code, not the alias.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")
    role_arn = _role(ctx, iam)
    fn = ctx.unique_name("sim2real-xsvc-cwal-")[:64]

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="source.handler", Code={"ZipFile": _bundle("pinned", 3)},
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
    lam.update_function_code(FunctionName=fn, ZipFile=_bundle("moving", 7))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    alias_sid = "cw-datasource-alias"
    lam.add_permission(FunctionName=fn, Qualifier=_ALIAS, StatementId=alias_sid,
                       Action="lambda:InvokeFunction", Principal=_PRINCIPAL,
                       SourceAccount=ctx.account)
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, Qualifier=_ALIAS, StatementId=alias_sid),
        "ResourceNotFoundException"))

    top = int(time.time()) // _STEP * _STEP - 2 * _STEP
    first_s = top - _SLOTS * _STEP
    first = datetime.fromtimestamp(first_s, timezone.utc)
    last = datetime.fromtimestamp(top, timezone.utc)
    grid = [first_s + n * _STEP for n in range(_SLOTS)]
    word = ctx.unique_name("w")

    pinned = [(f"pinned:{word}", "Complete", grid, [3.0 * (n + 1) for n in range(_SLOTS)], [])]
    got = _settle(lambda: _series(cw, f"{fn}:{_ALIAS}", word, first, last), pinned)
    assert got == pinned, f"alias-qualified connector: expected {pinned!r}, got {got!r}"

    refused = _series(cw, fn, word, first, last)
    denial = [(None, "Forbidden", [], [], [(
        "Forbidden", "Access denied when getting data. Check that the Lambda function exists "
        "and it has a policy to authorize your access")])]
    assert refused == denial, (
        f"unqualified name with only an alias-scoped grant: expected {denial!r}, got {refused!r}"
    )
    try:
        bare_policy = ("present", lam.get_policy(FunctionName=fn)["Policy"])
    except ClientError as exc:
        bare_policy = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert bare_policy == ("ResourceNotFoundException",
                           "The resource you requested does not exist."), (
        f"the unqualified function's GetPolicy answered {bare_policy!r}; it should hold no policy"
    )
    alias_policy = json.loads(lam.get_policy(FunctionName=fn, Qualifier=_ALIAS)["Policy"])
    sids = sorted(s["Sid"] for s in alias_policy["Statement"])
    assert sids == [alias_sid], f"the alias policy holds statements {sids!r}"

    bare_sid = "cw-datasource-latest"
    lam.add_permission(FunctionName=fn, StatementId=bare_sid, Action="lambda:InvokeFunction",
                       Principal=_PRINCIPAL, SourceAccount=ctx.account)
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId=bare_sid),
                             "ResourceNotFoundException"))
    moving = [(f"moving:{word}", "Complete", grid, [7.0 * (n + 1) for n in range(_SLOTS)], [])]
    got = _settle(lambda: _series(cw, fn, word, first, last), moving)
    assert got == moving, f"unqualified connector after its grant: expected {moving!r}, got {got!r}"

    again = _series(cw, f"{fn}:{_ALIAS}", word, first, last)
    assert again == pinned, f"the alias moved off its version: expected {pinned!r}, got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
