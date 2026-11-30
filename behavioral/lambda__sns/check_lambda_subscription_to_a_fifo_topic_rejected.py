"""lambda-subscription-to-a-fifo-topic-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-subscription-to-a-fifo-topic-rejected"
GROUP = "rejected"
SERVICES = ["lambda", "sns"]

_HANDLER = "def handler(event, context):\n    return len(event.get('Records', []))\n"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_FIFO_REFUSAL = "Invalid parameter: Invalid protocol type: lambda"


def _gone(undo, *missing: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while Lambda cannot yet assume the new role."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _endpoints(sns, topic_arn: str) -> list[tuple[str, str]]:
    found = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        found.extend((s["Protocol"], s["Endpoint"]) for s in page["Subscriptions"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control")
def run(ctx) -> None:
    """A FIFO topic refuses a Lambda function as a subscriber, and lists no subscription for it,
    while a standard topic accepts the identical function endpoint.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sns = ctx.client("sns")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-xsvc-fifolam-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn_arn = _make_function(ctx, lam, ctx.unique_name("sim2real-xsvc-fifolam-"), role_arn)

    standard = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-std-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=standard), "NotFound"))
    fifo = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-fifo-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"}, Tags=tag,
    )["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=fifo), "NotFound"))

    # Positive control: the same function endpoint is a valid subscriber of a standard topic.
    sub = sns.subscribe(TopicArn=standard, Protocol="lambda", Endpoint=fn_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert (attrs["TopicArn"], attrs["Protocol"], attrs["Endpoint"]) == (standard, "lambda", fn_arn), (
        f"the standard topic's lambda subscription reads back as {attrs!r}"
    )
    assert attrs["PendingConfirmation"] == "false", (
        f"a lambda subscription is confirmed at once, got PendingConfirmation "
        f"{attrs['PendingConfirmation']!r}"
    )

    got = _refusal(lambda: sns.subscribe(TopicArn=fifo, Protocol="lambda", Endpoint=fn_arn,
                                         ReturnSubscriptionArn=True))
    assert got == ("InvalidParameter", _FIFO_REFUSAL), (
        f"subscribing a function to a FIFO topic must be refused with "
        f"('InvalidParameter', {_FIFO_REFUSAL!r}), got {got!r}"
    )

    # The accepted subscription's listing bounds the window: only once the standard topic
    # lists it is the FIFO topic's empty listing evidence that nothing was created.
    listed: list = []
    for _ in range(10):
        listed = _endpoints(sns, standard)
        if listed:
            break
        time.sleep(2)
    assert listed == [("lambda", fn_arn)], (
        f"the standard topic should list exactly the one lambda subscription, got "
        f"{len(listed)} entries"
    )
    on_fifo = _endpoints(sns, fifo)
    assert on_fifo == [], f"the refused subscribe left subscriptions on the FIFO topic: {on_fifo!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
