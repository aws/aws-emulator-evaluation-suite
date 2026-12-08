"""event-subscription-delete-leaves-it-unreadable-unmodifiable-and-name-reusable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-delete-leaves-it-unreadable-unmodifiable-and-name-reusable"
GROUP = "lifecycle"
SERVICES = ["dms", "sns", "sts"]

_NF = "ResourceNotFoundFault"


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: swallow only ``not_found`` codes, raise everything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _limit(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _until_gone(ctx, dms, name: str) -> tuple[str, str]:
    """Poll describe-by-name until it is refused, returning that refusal."""
    deadline = time.monotonic() + _limit(ctx, 120.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription {name!r} was still described after its delete")
        time.sleep(2)


def _drop(ctx, dms, name: str) -> None:
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NF:
            raise
    deadline = time.monotonic() + _limit(ctx, 120.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NF:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription {name!r} still described at cleanup's end")
        time.sleep(2)


def _make_topic(ctx, sns, account: str) -> str:
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-dms-esdel-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert arn.split(":")[2:5] == ["sns", ctx.region, account], f"topic ARN shape: {arn!r}"
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "dms.amazonaws.com"},
        "Action": "sns:Publish",
        "Resource": arn,
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }
    sns.set_topic_attributes(
        TopicArn=arn,
        AttributeName="Policy",
        AttributeValue=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteEventSubscription returns the subscription it removes; afterwards describe, modify and
    a second delete are refused as not found, and the same name can be created again.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DeleteEventSubscription.html
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    account = ctx.client("sts").get_caller_identity()["Account"]
    topic = _make_topic(ctx, sns, account)
    name = ctx.unique_name("sim2real-dms-esdel-")

    def create():
        return dms.create_event_subscription(
            SubscriptionName=name,
            SnsTopicArn=topic,
            SourceType="replication-instance",
            EventCategories=["deletion"],
            Enabled=True,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["EventSubscription"]

    create()
    ctx.on_cleanup(lambda n=name: _drop(ctx, dms, n))
    live = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert [s["CustSubscriptionId"] for s in live] == [name], (
        f"before the delete, describe by name listed {[s['CustSubscriptionId'] for s in live]!r}"
    )

    removed = dms.delete_event_subscription(SubscriptionName=name)["EventSubscription"]
    assert removed["CustSubscriptionId"] == name, (
        f"delete returned subscription id {removed['CustSubscriptionId']!r}, expected the deleted one"
    )
    assert removed["SnsTopicArn"] == topic, "delete returned a topic other than the subscription's"
    assert removed["SourceType"] == "replication-instance", f"delete returned {removed['SourceType']!r}"
    assert removed["EventCategoriesList"] == ["deletion"], (
        f"delete returned categories {removed['EventCategoriesList']!r}"
    )

    gone = _until_gone(ctx, dms, name)
    assert gone == (_NF, "No Event Subscriptions found matching provided filters"), (
        f"describing the deleted subscription answered {gone!r}"
    )

    code, message = _refusal(lambda: dms.modify_event_subscription(SubscriptionName=name, Enabled=False))
    assert code == _NF and message.startswith("Event Subscription '") and message.endswith(
        "' does not exist."
    ), f"modifying the deleted subscription answered {code!r} {message!r}"
    code, message = _refusal(lambda: dms.delete_event_subscription(SubscriptionName=name))
    assert code == _NF and message.startswith("Event Subscription '") and message.endswith(
        "' does not exist."
    ), f"deleting the subscription a second time answered {code!r} {message!r}"

    again = create()
    assert again["CustSubscriptionId"] == name, (
        f"re-creating under the freed name echoed {again['CustSubscriptionId']!r}"
    )
    reread = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert [(s["CustSubscriptionId"], s["SnsTopicArn"] == topic) for s in reread] == [(name, True)], (
        f"the re-created subscription read back as {[s['CustSubscriptionId'] for s in reread]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
