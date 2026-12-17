"""modify-event-subscription-missing-topic-rejected-keeps-the-current-topic."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-event-subscription-missing-topic-rejected-keeps-the-current-topic"
GROUP = "event-subscription"
SERVICES = ["redshift"]

_LABEL = [{"Key": "purpose", "Value": CHECK}]


def _refused(call) -> tuple[int, str, str]:
    """(HTTP status, code, message) ``call`` is refused with; acceptance raises."""
    try:
        accepted = call()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"the modify was expected to be refused, it was accepted: {accepted!r}")


def _undo(delete, gone_code: str):
    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return undo


def _subscription(rs, name: str) -> dict:
    found = rs.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert len(found) == 1, f"reading the subscription by name returned {len(found)} entries"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Pointing a live event subscription at an SNS topic that does not exist is refused with 404
    SNSTopicArnNotFound and the subscription keeps its current topic and settings; the same modify
    naming an existing topic is accepted and the subscription reads back with that topic.
    """
    rs = ctx.client("redshift")
    sns = ctx.client("sns")

    current_arn = sns.create_topic(Name=ctx.unique_name(), Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=current_arn), "NotFound"))
    next_arn = sns.create_topic(Name=ctx.unique_name(), Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=next_arn), "NotFound"))
    absent_arn = f"arn:aws:sns:{ctx.region}:{ctx.account}:{ctx.unique_name('absent-')}"

    name = ctx.unique_name()
    rs.create_event_subscription(
        SubscriptionName=name,
        SnsTopicArn=current_arn,
        SourceType="cluster",
        Severity="ERROR",
        Enabled=True,
        Tags=_LABEL,
    )
    ctx.on_cleanup(
        _undo(lambda: rs.delete_event_subscription(SubscriptionName=name), "SubscriptionNotFound")
    )
    before = _subscription(rs, name)
    assert before["SnsTopicArn"] == current_arn, "the new subscription does not read back its topic"

    got = _refused(lambda: rs.modify_event_subscription(SubscriptionName=name, SnsTopicArn=absent_arn))
    # AWS words this refusal as a failed create although the call is a modify.
    want = (404, "SNSTopicArnNotFound", f"Failed to create Subscription. Topic: {absent_arn} not found.")
    assert got == want, f"modifying to a missing topic answered {got!r}, expected {want!r}"

    held = _subscription(rs, name)
    kept = (held["SnsTopicArn"], held["Severity"], held["SourceType"], held["Enabled"])
    assert kept == (current_arn, "ERROR", "cluster", True), (
        f"the refused modify changed the subscription to (topic is current: "
        f"{held['SnsTopicArn'] == current_arn}, {held['Severity']!r}, {held['SourceType']!r}, "
        f"{held['Enabled']!r})"
    )

    moved = rs.modify_event_subscription(SubscriptionName=name, SnsTopicArn=next_arn)
    assert moved["EventSubscription"]["SnsTopicArn"] == next_arn, (
        "the accepted modify did not echo the new topic"
    )
    after = _subscription(rs, name)
    assert (after["SnsTopicArn"], after["Severity"]) == (next_arn, "ERROR"), (
        f"after the accepted modify the subscription reads topic-is-new="
        f"{after['SnsTopicArn'] == next_arn}, severity {after['Severity']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
