"""event-subscription-modify-rejects-category-outside-source-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-modify-rejects-category-outside-source-type"
GROUP = "validation"
SERVICES = ["dms", "sns", "sts"]

_NOPE = "ResourceNotFoundFault"


def _teardown(undo, *not_found: str):
    """Cleanup that tolerates only the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` from the refusal ``fn`` meets; success is an assertion failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the modify to be refused; it returned {result!r}")


def _allowance(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _discard(ctx, dms, name: str) -> None:
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOPE:
            raise
    deadline = time.monotonic() + _allowance(ctx, 120.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOPE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription {name!r} is still listed after delete")
        time.sleep(2)


def _steady(ctx, dms, name: str) -> dict:
    """The one subscription by that name once it is no longer creating or modifying."""
    deadline = time.monotonic() + _allowance(ctx, 120.0)
    while True:
        rows = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
        assert len(rows) == 1, f"describe by name gave {len(rows)} rows"
        if rows[0]["Status"] not in ("creating", "modifying"):
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"status still {rows[0]['Status']!r} at the end of the wait")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Modifying a replication-task subscription to the instance-only category "low storage" is
    refused and leaves its categories as they were; the task category "configuration change" applies.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_ModifyEventSubscription.html
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    account = ctx.client("sts").get_caller_identity()["Account"]

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-dms-esmodcat-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    assert topic.split(":")[2:5] == ["sns", ctx.region, account], f"topic ARN shape: {topic!r}"
    sns.set_topic_attributes(
        TopicArn=topic,
        AttributeName="Policy",
        AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "dms.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic,
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            }],
        }),
    )

    name = ctx.unique_name("sim2real-dms-esmodcat-")
    dms.create_event_subscription(
        SubscriptionName=name,
        SnsTopicArn=topic,
        SourceType="replication-task",
        EventCategories=["creation"],
        Enabled=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _discard(ctx, dms, n))
    start = _steady(ctx, dms, name)
    assert start["EventCategoriesList"] == ["creation"], f"created with {start['EventCategoriesList']!r}"

    code, message = _rejection(lambda: dms.modify_event_subscription(
        SubscriptionName=name, SourceType="replication-task", EventCategories=["low storage"],
    ))
    assert (
        code == _NOPE
        and message.startswith("Category : ")
        and message.endswith(" not found for source type replication-task")
        and "low storage" in message
    ), f"modifying a replication-task subscription to 'low storage' was refused with {code!r} {message!r}"

    held = _steady(ctx, dms, name)
    assert (held["SourceType"], held["EventCategoriesList"]) == ("replication-task", ["creation"]), (
        f"after the refused modify the subscription reads {held['SourceType']!r} "
        f"{held['EventCategoriesList']!r}"
    )

    dms.modify_event_subscription(
        SubscriptionName=name, SourceType="replication-task", EventCategories=["configuration change"],
    )
    moved = _steady(ctx, dms, name)
    assert moved["EventCategoriesList"] == ["configuration change"], (
        f"the legal modify left categories {moved['EventCategoriesList']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
