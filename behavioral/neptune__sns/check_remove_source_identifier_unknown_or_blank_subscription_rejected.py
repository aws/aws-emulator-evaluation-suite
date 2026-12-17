"""remove-source-identifier-unknown-or-blank-subscription-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-source-identifier-unknown-or-blank-subscription-rejected"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]

_TAG = [{"Key": "sim2real", "Value": "neptune-sns-remove-source"}]


def _undo(call, *missing: str):
    """Teardown wrapper: re-raises anything but the resource's own not-found codes."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the refused ``call`` returns; success raises naming the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _sources(nep, name: str):
    """The subscription's SourceIdsList, or None when the member is absent."""
    found = nep.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert len(found) == 1, f"describe by name {name!r} returned {len(found)} subscriptions"
    return found[0].get("SourceIdsList")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RemoveSourceIdentifierFromSubscription needs a subscription name that exists: a blank one is
    InvalidParameterValue, an unknown one SubscriptionNotFound; the source stays until a valid remove.
    A subscription whose create named a topic SNS deleted never exists to remove from.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/api-events.html
    """
    sns = ctx.client("sns")
    nep = ctx.client("neptune")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-rms"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))

    group = ctx.unique_name("sim2real-xsvc-rms-pg")
    nep.create_db_parameter_group(DBParameterGroupName=group, DBParameterGroupFamily="neptune1.3",
                                  Description="sim2real event source", Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_db_parameter_group(DBParameterGroupName=group),
                         "DBParameterGroupNotFound"))

    sub = ctx.unique_name("sim2real-xsvc-rms-sub")
    nep.create_event_subscription(SubscriptionName=sub, SnsTopicArn=topic,
                                  SourceType="db-parameter-group", SourceIds=[group], Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=sub),
                         "SubscriptionNotFound"))
    assert _sources(nep, sub) == [group], "the created subscription does not list its source"

    gone = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-rms-gone"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=gone), "NotFound"))
    sns.delete_topic(TopicArn=gone)
    missing = _refusal(lambda: sns.get_topic_attributes(TopicArn=gone))
    assert missing == ("NotFound", "Topic does not exist"), (
        f"SNS answered {missing!r} for the topic it deleted"
    )
    stray = ctx.unique_name("sim2real-xsvc-rms-stray")
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=stray),
                         "SubscriptionNotFound"))
    made = _refusal(lambda: nep.create_event_subscription(
        SubscriptionName=stray, SnsTopicArn=gone, SourceType="db-parameter-group",
        SourceIds=[group], Tags=_TAG))
    assert made == ("SNSTopicArnNotFound",
                    f"Failed to create Subscription because of Topic {gone} Not Found."), (
        f"a create naming the deleted topic answered {made!r}"
    )
    orphaned = _refusal(lambda: nep.remove_source_identifier_from_subscription(
        SubscriptionName=stray, SourceIdentifier=group))
    assert orphaned == ("SubscriptionNotFound", f"Event Subscription {stray} not found."), (
        f"removing from the refused subscription answered {orphaned!r}"
    )

    ghost = ctx.unique_name("sim2real-xsvc-rms-ghost")
    unknown = _refusal(lambda: nep.remove_source_identifier_from_subscription(
        SubscriptionName=ghost, SourceIdentifier=group))
    assert unknown == ("SubscriptionNotFound", f"Event Subscription {ghost} not found."), (
        f"removing from a never-created subscription answered {unknown!r}"
    )

    blank = _refusal(lambda: nep.remove_source_identifier_from_subscription(
        SubscriptionName="", SourceIdentifier=group))
    assert blank == (
        "InvalidParameterValue",
        "The parameter Subscription Identifier must be provided and must not be blank.",
    ), f"removing with a blank subscription name answered {blank!r}"

    assert _sources(nep, sub) == [group], (
        f"a refused remove changed the real subscription's sources to {_sources(nep, sub)!r}"
    )

    removed = nep.remove_source_identifier_from_subscription(SubscriptionName=sub,
                                                             SourceIdentifier=group)
    assert "SourceIdsList" not in removed["EventSubscription"], (
        f"the remove response still lists {removed['EventSubscription'].get('SourceIdsList')!r}"
    )
    assert _sources(nep, sub) is None, (
        f"after the valid remove the subscription lists {_sources(nep, sub)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
