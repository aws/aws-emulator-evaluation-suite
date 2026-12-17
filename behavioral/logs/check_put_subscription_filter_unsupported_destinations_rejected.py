"""put-subscription-filter-unsupported-destinations-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-subscription-filter-unsupported-destinations-rejected"
GROUP = "subscription-filters"
SERVICES = ["logs", "iam", "lambda", "sns"]

_HANDLER = "def handler(event, context):\n    return {'received': True}\n"


def _gone_ok(undo, *absent: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` the call fails with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet AWS accepted it: {answer!r}")


def _clear_function_logs(logs, name: str, budget_s: float) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"function log group kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _group_arn(logs, name: str) -> str:
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for item in page["logGroups"]:
            if item["logGroupName"] == name:
                return item["arn"]
    raise AssertionError(f"log group {name!r} is not listed after its create")


def _filter_names(logs, group: str) -> list:
    pages = logs.get_paginator("describe_subscription_filters").paginate(logGroupName=group)
    return sorted(f["filterName"] for page in pages for f in page["subscriptionFilters"])


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _new_function(lam, name: str, role_arn: str, budget_s: float) -> str:
    """Create the function, retrying only while the new role is not yet assumable."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": _package()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidParameterValueException" and "assume" in err.get("Message", "")
            if not propagating or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("create_function did not return")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutSubscriptionFilter refuses a Lambda destination paired with a roleArn, an SNS topic
    destination, an unknown system field and any filter on a DELIVERY class group, while the same
    Lambda destination without a role subscribes a Standard group.
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sns = ctx.client("sns")
    region, account = ctx.region, ctx.account

    role = ctx.unique_name("sim2real-sf-fn-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for {role!r}"
    )

    fn = ctx.unique_name("sim2real-sf-target-")
    ctx.on_cleanup(lambda: _clear_function_logs(logs, f"/aws/lambda/{fn}", max(30.0, min(120.0, (ctx.time_left() or 900.0) / 4))))
    fn_arn = _new_function(lam, fn, role_arn, max(30.0, min(120.0, (ctx.time_left() or 900.0) / 3)))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{region}:{account}:function:{re.escape(fn)}", fn_arn), (
        "CreateFunction returned an ARN of unexpected shape"
    )
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-sf-topic-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{region}:{account}:sim2real-sf-topic-[\w-]+", topic_arn), (
        "CreateTopic returned an ARN of unexpected shape"
    )

    standard = ctx.unique_name("sim2real-sf-std-")
    logs.create_log_group(logGroupName=standard, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=standard), "ResourceNotFoundException"))
    delivery = ctx.unique_name("sim2real-sf-dlv-")
    logs.create_log_group(logGroupName=delivery, logGroupClass="DELIVERY", tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=delivery), "ResourceNotFoundException"))

    for sid, group in (("from-standard", standard), ("from-delivery", delivery)):
        arn = _group_arn(logs, group)
        assert re.fullmatch(rf"arn:aws[a-z-]*:logs:{region}:{account}:log-group:{re.escape(group)}:\*", arn), (
            f"log group {group!r} read back an ARN of unexpected shape"
        )
        lam.add_permission(
            FunctionName=fn,
            StatementId=sid,
            Action="lambda:InvokeFunction",
            Principal="logs.amazonaws.com",
            SourceArn=arn,
            SourceAccount=account,
        )

    accepted = ctx.unique_name("sim2real-sf-ok-")
    logs.put_subscription_filter(logGroupName=standard, filterName=accepted, filterPattern="", destinationArn=fn_arn)
    stored = logs.describe_subscription_filters(logGroupName=standard, filterNamePrefix=accepted)["subscriptionFilters"]
    assert [(f["filterName"], f["destinationArn"]) for f in stored] == [(accepted, fn_arn)], (
        f"the accepted filter read back {stored!r}"
    )

    cases = [
        (
            "lambda with roleArn",
            standard,
            {"destinationArn": fn_arn, "roleArn": role_arn},
            "destinationArn for vendor lambda cannot be used with roleArn",
        ),
        (
            "sns topic",
            standard,
            {"destinationArn": topic_arn},
            "PutSubscriptionFilter operation cannot work with destinationArn for vendor sns",
        ),
        (
            "unknown system field",
            standard,
            {"destinationArn": fn_arn, "emitSystemFields": ["bogus"]},
            "The provided system fields are invalid. The supported system fields are - "
            "[@aws.region, @aws.account, @source.log]",
        ),
        (
            "delivery class group",
            delivery,
            {"destinationArn": fn_arn},
            "Vendor not supported for Delivery log class",
        ),
    ]
    for label, group, params, message in cases:
        name = ctx.unique_name("sim2real-sf-no-")
        got = _refused(
            lambda g=group, n=name, p=params: logs.put_subscription_filter(
                logGroupName=g, filterName=n, filterPattern="", **p
            )
        )
        assert got == ("InvalidParameterException", message), f"{label}: PutSubscriptionFilter answered {got!r}"

    assert _filter_names(logs, standard) == [accepted], (
        f"the Standard group holds filters {_filter_names(logs, standard)!r}, expected only the accepted one"
    )
    assert _filter_names(logs, delivery) == [], "the DELIVERY group holds a subscription filter after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
