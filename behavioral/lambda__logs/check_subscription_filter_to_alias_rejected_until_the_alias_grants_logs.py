"""subscription-filter-to-alias-rejected-until-the-alias-grants-logs."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-filter-to-alias-rejected-until-the-alias-grants-logs"
GROUP = "subscription-permission"
SERVICES = ["lambda", "logs"]

_HANDLER = """
import base64
import gzip
import json


def handler(event, context):
    doc = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    for item in doc.get("logEvents", []):
        print("forwarded " + item["message"])
    return {"ok": True}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_REFUSED = (
    "Could not execute the lambda function. Make sure you have given CloudWatch Logs "
    "permission to execute your function."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sink.py", _HANDLER)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _filters(logs, group: str) -> list[dict]:
    return [f for page in logs.get_paginator("describe_subscription_filters").paginate(
        logGroupName=group) for f in page["subscriptionFilters"]]


def _forwarded(logs, group: str, token: str) -> list[tuple[str, str]]:
    """``(stream, message)`` of every forwarded line in the sink's group carrying ``token``."""
    out = []
    for page in logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, filterPattern=f'"forwarded" "{token}"'
    ):
        out.extend((e["logStreamName"], e["message"]) for e in page["events"])
    return out


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A logs invoke permission on the unqualified function does not cover its alias: a filter to
    the alias is refused and not stored until the alias grants logs, and then delivers to version 1.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-sa-")
    role = ctx.unique_name("sim2real-xsvc-sa-role-")
    source = ctx.unique_name("sim2real-xsvc-sa-src-")
    sink_group = f"/aws/lambda/{fn}"
    filter_name = "to-live-alias"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC), "NoSuchEntity"
    ))
    ctx.on_cleanup(lambda: _reap_log_group(logs, sink_group))

    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="sink.handler",
                Code={"ZipFile": _code_zip()}, Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates it.
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    alias_arn = lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=version)["AliasArn"]
    assert alias_arn == f"{fn_arn}:live", "the alias ARN is not the function ARN plus ':live'"

    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=source),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="app")
    source_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{source}:*"

    lam.add_permission(
        FunctionName=fn, StatementId="logs-unqualified", Action="lambda:InvokeFunction",
        Principal="logs.amazonaws.com", SourceArn=source_arn, SourceAccount=ctx.account,
    )
    # Control: the unqualified grant is live, so a filter to the unqualified function is accepted.
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=source, filterName="to-function"),
        "ResourceNotFoundException",
    ))
    for attempt in range(10):
        try:
            logs.put_subscription_filter(
                logGroupName=source, filterName="to-function", filterPattern="",
                destinationArn=fn_arn,
            )
            break
        except ClientError as exc:
            # A just-added permission takes a moment to be honoured by the test invoke.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    logs.delete_subscription_filter(logGroupName=source, filterName="to-function")
    assert _filters(logs, source) == [], "the control filter is still listed after its delete"

    # The filter is the one refused; it is deleted first if a target wrongly stores it.
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=source, filterName=filter_name),
        "ResourceNotFoundException",
    ))
    got = _refusal(lambda: logs.put_subscription_filter(
        logGroupName=source, filterName=filter_name, filterPattern="", destinationArn=alias_arn,
    ))
    assert got == ("InvalidParameterException", _REFUSED), (
        f"a filter to an alias holding no logs permission answered {got!r}"
    )
    stored = _filters(logs, source)
    assert stored == [], f"the refused filter was stored anyway: {len(stored)} filter(s)"

    lam.add_permission(
        FunctionName=fn, Qualifier="live", StatementId="logs-live", Action="lambda:InvokeFunction",
        Principal="logs.amazonaws.com", SourceArn=source_arn, SourceAccount=ctx.account,
    )
    for attempt in range(10):
        try:
            logs.put_subscription_filter(
                logGroupName=source, filterName=filter_name, filterPattern="",
                destinationArn=alias_arn,
            )
            break
        except ClientError as exc:
            # The new alias permission takes a moment to be honoured by the test invoke.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    stored = _filters(logs, source)
    assert [(f["filterName"], f["destinationArn"]) for f in stored] == [(filter_name, alias_arn)], (
        f"after the alias grant the group holds {len(stored)} filter(s) not matching the alias one"
    )

    token = ctx.unique_name("fw-")
    logs.put_log_events(logGroupName=source, logStreamName="app", logEvents=[
        {"timestamp": int(time.time() * 1000), "message": f"order {token}"},
    ])
    deadline = time.monotonic() + 180
    while True:
        try:
            seen = _forwarded(logs, sink_group, token)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            seen = []
        if seen:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the event written after the alias grant never reached the alias")
        time.sleep(3)
    assert [m for _, m in seen] == [f"forwarded order {token}\n"], (
        f"the alias forwarded {[m for _, m in seen]!r}"
    )
    assert all("[1]" in s for s, _ in seen), (
        f"forwarded lines came from streams {[s for s, _ in seen]!r}, not version 1's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
