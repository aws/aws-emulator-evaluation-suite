"""event-subscription-status-stays-active-through-source-changes-and-deleted-topic-retarget."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-status-stays-active-through-source-changes-and-deleted-topic-retarget"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]

_TAG = [{"Key": "sim2real", "Value": "neptune-sns-status"}]
_CREATED = {"creating", "active"}
_MODIFIED = {"modifying", "active"}


def _undo(call, *missing: str):
    """Cleanup for ``call`` that raises unless the error is one of the ``missing`` codes."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _settled(nep, name: str, budget_s: float = 120.0) -> dict:
    """Poll the subscription until its Status is active; raise naming the last status seen."""
    deadline = time.monotonic() + budget_s
    while True:
        sub = nep.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"][0]
        assert sub["Status"] in _CREATED | _MODIFIED, (
            f"a healthy subscription read {sub['Status']!r}"
        )
        if sub["Status"] == "active":
            return sub
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription still {sub['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Each subscription mutation answers a creating, modifying or active Status and settles active;
    a retarget lands on a live SNS topic, one to a topic deleted in SNS is refused and changes nothing.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/api-events.html
    """
    sns = ctx.client("sns")
    nep = ctx.client("neptune")

    live = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-st-live"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=live))
    other = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-st-next"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=other))

    group = ctx.unique_name("sim2real-xsvc-st-pg")
    nep.create_db_parameter_group(DBParameterGroupName=group, DBParameterGroupFamily="neptune1.3",
                                  Description="sim2real event source", Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_db_parameter_group(DBParameterGroupName=group),
                         "DBParameterGroupNotFound"))

    name = ctx.unique_name("sim2real-xsvc-st-sub")
    answers = [nep.create_event_subscription(SubscriptionName=name, SnsTopicArn=live,
                                             SourceType="db-parameter-group", Tags=_TAG)]
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=name),
                         "SubscriptionNotFound"))
    assert _settled(nep, name)["SnsTopicArn"] == live, "the new subscription names another topic"

    answers.append(nep.add_source_identifier_to_subscription(SubscriptionName=name,
                                                             SourceIdentifier=group))
    assert _settled(nep, name).get("SourceIdsList") == [group], "the added source is not listed"
    answers.append(nep.remove_source_identifier_from_subscription(SubscriptionName=name,
                                                                  SourceIdentifier=group))
    assert "SourceIdsList" not in _settled(nep, name), "the removed source is still listed"
    answers.append(nep.modify_event_subscription(SubscriptionName=name, Enabled=False))
    assert _settled(nep, name)["Enabled"] is False, "Enabled=false did not stick"

    statuses = [a["EventSubscription"]["Status"] for a in answers]
    assert statuses[0] in _CREATED and set(statuses[1:]) <= _MODIFIED, (
        f"subscription mutations answered statuses {statuses!r}"
    )

    moved = nep.modify_event_subscription(SubscriptionName=name, SnsTopicArn=other)
    assert moved["EventSubscription"]["Status"] in _MODIFIED, (
        f"the retarget answered Status {moved['EventSubscription']['Status']!r}"
    )
    assert _settled(nep, name)["SnsTopicArn"] == other, "the retarget to a live topic did not land"

    gone = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-st-gone"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=gone), "NotFound"))
    sns.delete_topic(TopicArn=gone)
    missing = _refusal(lambda: sns.get_topic_attributes(TopicArn=gone))
    assert missing == ("NotFound", "Topic does not exist"), (
        f"SNS still answers for the deleted topic: {missing!r}"
    )

    got = _refusal(lambda: nep.modify_event_subscription(SubscriptionName=name, SnsTopicArn=gone))
    assert got == ("SNSTopicArnNotFound",
                   f"Failed to create Subscription because of Topic {gone} Not Found."), (
        f"retargeting to the deleted topic answered {got!r}"
    )
    kept = _settled(nep, name)
    assert (kept["SnsTopicArn"], kept["Enabled"]) == (other, False), (
        f"the refused retarget changed the subscription to {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
