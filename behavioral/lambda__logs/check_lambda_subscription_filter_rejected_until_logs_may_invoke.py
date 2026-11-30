"""lambda-subscription-filter-rejected-until-logs-may-invoke."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-subscription-filter-rejected-until-logs-may-invoke"
GROUP = "subscription-permission"
SERVICES = ["lambda", "logs"]

_SOURCE = (
    "import base64, gzip, json\n"
    "def handler(event, context):\n"
    "    batch = json.loads(gzip.decompress(base64.b64decode(event['awslogs']['data'])))\n"
    "    for item in batch.get('logEvents', []):\n"
    "        print('relayed ' + batch['logGroup'] + ' ' + item['message'])\n"
    "    return {'ok': True}\n"
)
_NOT_INVOCABLE = (
    "Could not execute the lambda function. Make sure you have given CloudWatch Logs "
    "permission to execute your function."
)
_BASIC_EXECUTION = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s} s")
            time.sleep(interval_s)


def _drop_role(iam, role: str) -> None:
    iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC_EXECUTION)
    iam.delete_role(RoleName=role)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried while the fresh execution role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Handler="app.handler",
                                Role=role_arn, Code={"ZipFile": _package()}, Timeout=15,
                                Tags={"sim2real": CHECK})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _filters(logs, group: str) -> list:
    pages = logs.get_paginator("describe_subscription_filters").paginate(logGroupName=group)
    return [f for page in pages for f in page["subscriptionFilters"]]


def _relayed(logs, group: str, needle: str) -> list:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{needle}"')
        return [e["message"].rstrip("\n") for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:eventing",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A subscription filter to a Lambda function is refused while the function grants
    CloudWatch Logs no invoke permission; after the grant the identical call succeeds and delivers.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = ctx.unique_name("sim2real-xsvc-sfp-")
    role = ctx.unique_name("sim2real-xsvc-sfp-")
    fn_group = f"/aws/lambda/{fn}"
    source = ctx.unique_name("/sim2real-xsvc/sfp-")
    filter_name = ctx.unique_name("sim2real-xsvc-sfp-")
    token = uuid.uuid4().hex

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_EXECUTION)

    ctx.on_cleanup(lambda: _reap_log_group(logs, fn_group))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]

    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=source),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="app")
    source_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{source}:*"

    def subscribe():
        return logs.put_subscription_filter(logGroupName=source, filterName=filter_name,
                                            filterPattern="", destinationArn=fn_arn)

    got = _refusal(subscribe)
    assert got == ("InvalidParameterException", _NOT_INVOCABLE), (
        f"a filter to a function with no resource policy returned {got!r}, expected "
        f"InvalidParameterException with {_NOT_INVOCABLE!r}")
    present = _filters(logs, source)
    assert present == [], f"the refused call left {len(present)} subscription filter(s) on the group"

    lam.add_permission(FunctionName=fn, StatementId="logs-invoke", Action="lambda:InvokeFunction",
                       Principal="logs.amazonaws.com", SourceArn=source_arn,
                       SourceAccount=ctx.account)

    # A resource-policy change reaches CloudWatch Logs after a short delay; retry the same call.
    delay = 2.0
    for attempt in range(10):
        try:
            subscribe()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=source, filterName=filter_name),
        "ResourceNotFoundException"))

    present = _filters(logs, source)
    assert [(f["filterName"], f["destinationArn"]) for f in present] == [(filter_name, fn_arn)], (
        f"DescribeSubscriptionFilters reports {[f['filterName'] for f in present]!r} after the grant")

    logs.put_log_events(logGroupName=source, logStreamName="app", logEvents=[
        {"timestamp": int(time.time() * 1000), "message": f"order {token} accepted"}])
    expected = f"relayed {source} order {token} accepted"
    deadline = time.monotonic() + 150
    while True:
        seen = _relayed(logs, fn_group, token)
        if seen:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the subscribed function logged no relayed event within 150 s")
        time.sleep(4)
    assert set(seen) == {expected}, f"the function relayed {seen!r}, expected only {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
