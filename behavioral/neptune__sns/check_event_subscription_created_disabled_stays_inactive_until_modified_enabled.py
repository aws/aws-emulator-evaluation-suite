"""event-subscription-created-disabled-stays-inactive-until-modified-enabled."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-created-disabled-stays-inactive-until-modified-enabled"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]

_TAG = [{"Key": "sim2real", "Value": "neptune-sns-enabled-flag"}]


def _undo(call, *missing: str):
    """A cleanup that runs ``call`` and treats only the named not-found codes as already gone."""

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
    raise AssertionError(f"the call was accepted: {answer!r}")


def _read(nep, name: str) -> dict:
    """The one subscription DescribeEventSubscriptions returns for ``name``."""
    found = nep.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert len(found) == 1, f"describe by name {name!r} returned {len(found)} subscriptions"
    return found[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subscription created with Enabled=false stays disabled on every read, even after a source
    is added, while its twin created without the flag is enabled; ModifyEventSubscription flips it.
    A disabled create still needs a topic SNS holds.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/api-events.html
    """
    sns = ctx.client("sns")
    nep = ctx.client("neptune")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-enf"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))

    group = ctx.unique_name("sim2real-xsvc-enf-pg")
    nep.create_db_parameter_group(DBParameterGroupName=group, DBParameterGroupFamily="neptune1.3",
                                  Description="sim2real event source", Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_db_parameter_group(DBParameterGroupName=group),
                         "DBParameterGroupNotFound"))

    off = ctx.unique_name("sim2real-xsvc-enf-off")
    made = nep.create_event_subscription(SubscriptionName=off, SnsTopicArn=topic,
                                         SourceType="db-parameter-group", Enabled=False, Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=off),
                         "SubscriptionNotFound"))
    assert made["EventSubscription"]["Enabled"] is False, (
        f"create with Enabled=false answered Enabled={made['EventSubscription']['Enabled']!r}"
    )

    on = ctx.unique_name("sim2real-xsvc-enf-on")
    twin = nep.create_event_subscription(SubscriptionName=on, SnsTopicArn=topic,
                                         SourceType="db-parameter-group", Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=on),
                         "SubscriptionNotFound"))
    assert twin["EventSubscription"]["Enabled"] is True, (
        f"create without Enabled answered Enabled={twin['EventSubscription']['Enabled']!r}, "
        "expected the default True"
    )

    stored = _read(nep, off)
    assert (stored["Enabled"], stored["SnsTopicArn"], stored["SourceType"]) == (
        False, topic, "db-parameter-group"
    ), f"disabled subscription read back as {stored!r}"
    assert _read(nep, on)["Enabled"] is True, "the default-enabled twin read back disabled"

    nep.add_source_identifier_to_subscription(SubscriptionName=off, SourceIdentifier=group)
    after_add = _read(nep, off)
    assert after_add.get("SourceIdsList") == [group], (
        f"source list after adding the parameter group is {after_add.get('SourceIdsList')!r}"
    )
    assert after_add["Enabled"] is False, "adding a source identifier enabled the subscription"

    nep.modify_event_subscription(SubscriptionName=off, Enabled=True)
    enabled = _read(nep, off)
    assert (enabled["Enabled"], enabled["SnsTopicArn"], enabled.get("SourceIdsList")) == (
        True, topic, [group]
    ), f"after Enabled=true the subscription reads {enabled!r}"

    nep.modify_event_subscription(SubscriptionName=off, Enabled=False)
    assert _read(nep, off)["Enabled"] is False, "Enabled=false did not disable it again"
    assert _read(nep, on)["Enabled"] is True, "modifying one subscription changed its twin"

    gone = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-enf-gone"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=gone), "NotFound"))
    sns.delete_topic(TopicArn=gone)
    missing = _refusal(lambda: sns.get_topic_attributes(TopicArn=gone))
    assert missing == ("NotFound", "Topic does not exist"), (
        f"SNS answered {missing!r} for the topic it deleted"
    )
    dark = ctx.unique_name("sim2real-xsvc-enf-dark")
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=dark),
                         "SubscriptionNotFound"))
    refused = _refusal(lambda: nep.create_event_subscription(
        SubscriptionName=dark, SnsTopicArn=gone, SourceType="db-parameter-group",
        Enabled=False, Tags=_TAG))
    assert refused == ("SNSTopicArnNotFound",
                       f"Failed to create Subscription because of Topic {gone} Not Found."), (
        f"a disabled create naming the deleted topic answered {refused!r}"
    )
    absent = _refusal(lambda: nep.describe_event_subscriptions(SubscriptionName=dark))
    assert absent == ("SubscriptionNotFound", f"Event Subscription {dark} not found."), (
        f"the refused disabled create left a readable subscription: {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
