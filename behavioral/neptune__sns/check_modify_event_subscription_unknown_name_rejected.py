"""modify-event-subscription-unknown-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-event-subscription-unknown-name-rejected"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]

_TAG = [{"Key": "sim2real", "Value": "neptune-sns-modify-unknown"}]


def _undo(call, *missing: str):
    """Cleanup for ``call``; only the listed not-found codes count as already deleted."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyEventSubscription on a name never created is refused SubscriptionNotFound and creates
    nothing, even when the topic it names was deleted in SNS, while the same retarget to another
    SNS topic lands on a subscription that exists.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/api-events.html
    """
    sns = ctx.client("sns")
    nep = ctx.client("neptune")

    first = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-mod-a"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=first))
    second = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-mod-b"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=second))

    real = ctx.unique_name("sim2real-xsvc-mod-real")
    nep.create_event_subscription(SubscriptionName=real, SnsTopicArn=first,
                                  SourceType="db-parameter-group", Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=real),
                         "SubscriptionNotFound"))

    nep.modify_event_subscription(SubscriptionName=real, SnsTopicArn=second)
    moved = nep.describe_event_subscriptions(SubscriptionName=real)["EventSubscriptionsList"]
    assert [s["SnsTopicArn"] for s in moved] == [second], (
        f"after retargeting, the existing subscription points at {moved!r}"
    )

    ghost = ctx.unique_name("sim2real-xsvc-mod-ghost")
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=ghost),
                         "SubscriptionNotFound"))
    got = _refusal(lambda: nep.modify_event_subscription(SubscriptionName=ghost,
                                                         SnsTopicArn=first))
    assert got == ("SubscriptionNotFound", f"Event Subscription {ghost} not found."), (
        f"modifying a never-created subscription answered {got!r}"
    )

    gone = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-mod-gone"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=gone), "NotFound"))
    sns.delete_topic(TopicArn=gone)
    missing = _refusal(lambda: sns.get_topic_attributes(TopicArn=gone))
    assert missing == ("NotFound", "Topic does not exist"), (
        f"SNS answered {missing!r} for the topic it deleted"
    )
    both = _refusal(lambda: nep.modify_event_subscription(SubscriptionName=ghost,
                                                          SnsTopicArn=gone))
    assert both == ("SubscriptionNotFound", f"Event Subscription {ghost} not found."), (
        f"an unknown name retargeted to a deleted topic answered {both!r}"
    )

    seen = _refusal(lambda: nep.describe_event_subscriptions(SubscriptionName=ghost))
    assert seen == ("SubscriptionNotFound", f"Event Subscription {ghost} not found."), (
        f"after the refused modify, describing that name answered {seen!r}"
    )
    kept = nep.describe_event_subscriptions(SubscriptionName=real)["EventSubscriptionsList"]
    assert [s["SnsTopicArn"] for s in kept] == [second], (
        f"the refused modify changed the existing subscription to {kept!r}"
    )

    nep.create_event_subscription(SubscriptionName=ghost, SnsTopicArn=second,
                                  SourceType="db-parameter-group", Tags=_TAG)
    nep.modify_event_subscription(SubscriptionName=ghost, SnsTopicArn=first)
    landed = nep.describe_event_subscriptions(SubscriptionName=ghost)["EventSubscriptionsList"]
    assert [s["SnsTopicArn"] for s in landed] == [first], (
        f"once the name exists, the identical modify left it at {landed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
