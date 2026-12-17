"""event-subscription-on-topic-deleted-through-sns-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-on-topic-deleted-through-sns-rejected"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")



def _topic_gone(sns, arn: str, budget_s: float = 60.0) -> None:
    """Poll SNS until it reports the topic missing."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sns.get_topic_attributes(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"SNS still serves the deleted topic after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Neptune refuses an event subscription on a topic that SNS has deleted, creating nothing,
    and accepts the same request once a topic of that name exists again.
    """
    nep = ctx.client("neptune")
    sns = ctx.client("sns")
    topic_name = ctx.unique_name("sim2real-xsvc-nepdel-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    topic_arn = sns.create_topic(Name=topic_name, Tags=tags_)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    control = ctx.unique_name("sim2real-xsvc-nepctl-")
    ctx.on_cleanup(_teardown(lambda: nep.delete_event_subscription(SubscriptionName=control),
                             "SubscriptionNotFound"))
    made = nep.create_event_subscription(SubscriptionName=control, SnsTopicArn=topic_arn,
                                         Tags=tags_)["EventSubscription"]
    assert made["SnsTopicArn"] == topic_arn, (
        f"the live-topic subscription carries topic {made['SnsTopicArn']!r}, not the one it named"
    )
    nep.delete_event_subscription(SubscriptionName=control)
    gone = _refusal(lambda: nep.describe_event_subscriptions(SubscriptionName=control))
    code, message = gone
    assert (code == "SubscriptionNotFound" and message.startswith("Event Subscription ")
            and message.endswith(" not found.")), (
        f"reading the deleted control subscription gave {gone!r}"
    )

    sns.delete_topic(TopicArn=topic_arn)
    _topic_gone(sns, topic_arn)

    probe = ctx.unique_name("sim2real-xsvc-nepsub-")
    ctx.on_cleanup(_teardown(lambda: nep.delete_event_subscription(SubscriptionName=probe),
                             "SubscriptionNotFound"))
    refused = _refusal(lambda: nep.create_event_subscription(
        SubscriptionName=probe, SnsTopicArn=topic_arn, Tags=tags_))
    code, message = refused
    assert (code == "SNSTopicArnNotFound"
            and message.startswith("Failed to create Subscription because of Topic ")
            and message.endswith(" Not Found.")), f"subscribing to the deleted topic gave {refused!r}"
    absent = _refusal(lambda: nep.describe_event_subscriptions(SubscriptionName=probe))
    code, message = absent
    assert (code == "SubscriptionNotFound" and message.startswith("Event Subscription ")
            and message.endswith(" not found.")), (
        f"the refused subscription reads back as {absent!r}"
    )

    again = sns.create_topic(Name=topic_name, Tags=tags_)["TopicArn"]
    assert again == topic_arn, f"recreating the topic by name returned {again!r}, not the same ARN"
    sub = nep.create_event_subscription(SubscriptionName=probe, SnsTopicArn=topic_arn,
                                        Tags=tags_)["EventSubscription"]
    assert sub["CustSubscriptionId"] == probe, f"the retried create returned {sub!r}"
    listed = nep.describe_event_subscriptions(SubscriptionName=probe)["EventSubscriptionsList"]
    assert [s["SnsTopicArn"] for s in listed] == [topic_arn], (
        f"the subscription created on the recreated topic reads back as {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
