"""subscription-filter-to-unqualified-function-rejected-when-only-its-alias-is-permitted."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-filter-to-unqualified-function-rejected-when-only-its-alias-is-permitted"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_ALIAS = "live"
_REFUSAL = (
    "Could not execute the lambda function. Make sure you have given CloudWatch Logs "
    "permission to execute your function."
)

_RECEIVER = """\
import base64
import gzip
import json

def on_logs(event, context):
    doc = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    for item in doc.get("logEvents", []):
        print("relayed " + item["message"])
    return {"count": len(doc.get("logEvents", []))}
"""

_VERSION_STREAM = re.compile(r"^\d{4}/\d{2}/\d{2}/\[(?P<ver>[^\]]+)\][0-9a-f]{32}$")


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip_receiver() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("receiver.py", _RECEIVER)
    return buf.getvalue()


def _receiver_role(ctx, iam, fn: str) -> str:
    """An execution role limited to writing the receiver's own default log group."""
    role = ctx.unique_name("sim2real-xsvc-als-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    own = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    iam.put_role_policy(RoleName=role, PolicyName="receiver-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [own, f"{own}:*"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="receiver-logs"),
        "NoSuchEntity"))
    return arn


def _create_receiver(lam, fn: str, role_arn: str) -> str:
    """Create the receiver, retrying only while the new role is not yet assumable; return its ARN."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="receiver.on_logs", Code={"ZipFile": _zip_receiver()},
                MemorySize=128, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in err.get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _filters(logs, group: str) -> list[dict]:
    return logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An invoke permission scoped to a function alias does not cover the unqualified function: a
    subscription filter to the bare ARN is refused, while one to the alias ARN delivers through it.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-als-")
    source = ctx.unique_name("/sim2real-xsvc/alias-src-")
    receiver_group = f"/aws/lambda/{fn}"
    role_arn = _receiver_role(ctx, ctx.client("iam"), fn)

    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=source),
                             "ResourceNotFoundException"))
    source_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{source}:*"

    ctx.on_cleanup(lambda: _reap_log_group(logs, receiver_group))
    fn_arn = _create_receiver(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    version = lam.publish_version(FunctionName=fn)["Version"]
    alias_arn = lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=version)["AliasArn"]
    assert alias_arn == f"{fn_arn}:{_ALIAS}", "the alias ARN is not the function ARN plus ':live'"

    lam.add_permission(
        FunctionName=fn, Qualifier=_ALIAS, StatementId="logs-to-alias",
        Action="lambda:InvokeFunction", Principal="logs.amazonaws.com",
        SourceArn=source_arn, SourceAccount=ctx.account,
    )
    policy = json.loads(lam.get_policy(FunctionName=fn, Qualifier=_ALIAS)["Policy"])
    assert [s["Sid"] for s in policy["Statement"]] == ["logs-to-alias"], (
        f"the alias policy holds statements {[s['Sid'] for s in policy['Statement']]!r}"
    )

    filter_name = "relay"
    got = _refusal(lambda: logs.put_subscription_filter(
        logGroupName=source, filterName=filter_name, filterPattern="",
        destinationArn=fn_arn,
    ))
    assert got == ("InvalidParameterException", _REFUSAL), (
        f"a filter to the unqualified function was refused with {got!r}, "
        f"expected ('InvalidParameterException', {_REFUSAL!r})"
    )
    assert _filters(logs, source) == [], "the refused filter was stored on the source group"

    for attempt in range(10):
        try:
            logs.put_subscription_filter(
                logGroupName=source, filterName=filter_name, filterPattern="",
                destinationArn=alias_arn,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != ("InvalidParameterException", _REFUSAL) \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=source, filterName=filter_name),
        "ResourceNotFoundException"))
    stored = _filters(logs, source)
    assert [(f["filterName"], f["destinationArn"]) for f in stored] == [(filter_name, alias_arn)], (
        f"the source group holds {len(stored)} filter(s); expected only the alias-bound one"
    )

    stream = "feed"
    logs.create_log_stream(logGroupName=source, logStreamName=stream)
    marker = ctx.unique_name("sim2real-relay-")
    logs.put_log_events(logGroupName=source, logStreamName=stream,
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": marker}])

    deadline = time.monotonic() + 180
    hits: list[dict] = []
    while not hits:
        assert time.monotonic() < deadline, (
            f"the alias never relayed the source line into {receiver_group} within 180 s"
        )
        time.sleep(5)
        try:
            hits = [e for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=receiver_group, filterPattern=f'"{marker}"')
                for e in page["events"] if e["message"].rstrip("\n") == f"relayed {marker}"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    qualifiers = {m["ver"] for m in (_VERSION_STREAM.match(e["logStreamName"]) for e in hits) if m}
    assert qualifiers == {version}, (
        f"the relayed line ran under version qualifier(s) {sorted(qualifiers)!r}, "
        f"expected only the alias's version {version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
