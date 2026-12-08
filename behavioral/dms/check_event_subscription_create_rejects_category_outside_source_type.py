"""event-subscription-create-rejects-category-outside-source-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-create-rejects-category-outside-source-type"
GROUP = "validation"
SERVICES = ["dms", "sns", "sts"]

_NOT_THERE = "ResourceNotFoundFault"


def _teardown(undo, *not_found: str):
    """Undo at cleanup, raising on anything but ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {result!r}")


def _window(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _clear(ctx, dms, name: str) -> None:
    """Delete the subscription if it exists and poll until it is no longer described."""
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_THERE:
            raise
    deadline = time.monotonic() + _window(ctx, 120.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_THERE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription {name!r} remained after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication-instance subscription naming the task-only category "state change" is refused
    and nothing is created; the same request with the instance category "low storage" succeeds.

    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Events.html
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    account = ctx.client("sts").get_caller_identity()["Account"]

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-dms-escat-"),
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

    offered = {
        g["SourceType"]: set(g["EventCategories"])
        for g in dms.describe_event_categories()["EventCategoryGroupList"]
    }
    assert "state change" in offered.get("replication-task", set()), (
        f"replication-task categories are {sorted(offered.get('replication-task', []))!r}"
    )
    assert "state change" not in offered.get("replication-instance", set()), (
        f"replication-instance categories are {sorted(offered.get('replication-instance', []))!r}"
    )

    name = ctx.unique_name("sim2real-dms-escat-")
    ctx.on_cleanup(lambda n=name: _clear(ctx, dms, n))

    def create(categories):
        return dms.create_event_subscription(
            SubscriptionName=name,
            SnsTopicArn=topic,
            SourceType="replication-instance",
            EventCategories=categories,
            Enabled=True,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    code, message = _refused(lambda: create(["state change"]))
    assert (
        code == _NOT_THERE
        and message.startswith("Category : ")
        and message.endswith(" not found for source type replication-instance")
        and "state change" in message
    ), f"a replication-instance subscription to 'state change' was refused with {code!r} {message!r}"

    absent = _refused(lambda: dms.describe_event_subscriptions(SubscriptionName=name))
    assert absent == (_NOT_THERE, "No Event Subscriptions found matching provided filters"), (
        f"after the refused create, describing its name answered {absent!r}"
    )

    made = create(["low storage"])["EventSubscription"]
    assert made["CustSubscriptionId"] == name, f"the control create echoed {made['CustSubscriptionId']!r}"
    assert made["EventCategoriesList"] == ["low storage"], (
        f"the control create echoed categories {made['EventCategoriesList']!r}"
    )
    found = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert [(s["CustSubscriptionId"], s["SourceType"]) for s in found] == [(name, "replication-instance")], (
        f"the control subscription read back as {[s['SourceType'] for s in found]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
