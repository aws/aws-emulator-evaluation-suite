"""modify-event-subscription-rejects-a-missing-topic-and-keeps-the-current-one."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-event-subscription-rejects-a-missing-topic-and-keeps-the-current-one"
GROUP = "event-notifications"
SERVICES = ["docdb", "sns"]

_LABELS = [{"Key": "sim2real", "Value": CHECK}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyEventSubscription refuses an SNS topic ARN that resolves to no topic and leaves the
    subscription on its current topic, while the same call naming a live topic moves it."""
    docdb = ctx.client("docdb")
    sns = ctx.client("sns")

    first, _ = _topic(ctx, sns, "one")
    second, prefix = _topic(ctx, sns, "two")
    absent = prefix + ctx.unique_name("sim2real-xsvc-notopic-")
    assert absent not in _topics(sns), f"the topic ARN meant to be absent resolves: {absent!r}"

    sub_name = ctx.unique_name("sim2real-xsvc-evmod-").lower()
    docdb.create_event_subscription(
        SubscriptionName=sub_name,
        SnsTopicArn=first,
        SourceType="db-cluster",
        Enabled=True,
        Tags=_LABELS,
    )
    ctx.on_cleanup(_unless_missing(
        lambda: docdb.delete_event_subscription(SubscriptionName=sub_name), "SubscriptionNotFound"))

    try:
        docdb.modify_event_subscription(SubscriptionName=sub_name, SnsTopicArn=absent)
        raise AssertionError(f"ModifyEventSubscription accepted topic {absent!r}, which does not exist")
    except ClientError as exc:
        err = exc.response["Error"]
    assert err["Code"] == "SNSTopicArnNotFound", f"expected SNSTopicArnNotFound, got {err!r}"
    assert err["Message"] == f"Failed to create Subscription because of Topic {absent} Not Found.", f"unexpected refusal message: {err['Message']!r}"

    kept = _subscription(docdb, sub_name)
    assert kept["SnsTopicArn"] == first, (
        f"after the refused change the subscription names {kept['SnsTopicArn']!r}, not its original topic"
    )

    moved = docdb.modify_event_subscription(SubscriptionName=sub_name, SnsTopicArn=second)
    assert moved["EventSubscription"]["SnsTopicArn"] == second, f"the accepted change answered {moved!r}"
    now = _subscription(docdb, sub_name)
    assert now["SnsTopicArn"] == second, f"the subscription names {now['SnsTopicArn']!r} after the move"

    docdb.delete_event_subscription(SubscriptionName=sub_name)
    try:
        docdb.describe_event_subscriptions(SubscriptionName=sub_name)
        raise AssertionError(f"subscription {sub_name} still describes after its delete")
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "SubscriptionNotFound", (
            f"describing the deleted subscription answered {exc.response['Error']!r}"
        )


def _unless_missing(fn, *gone: str):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _topic(ctx, sns, label: str) -> tuple:
    """A new topic's ARN, matched against the name sent, and the ARN prefix before that name."""
    name = ctx.unique_name(f"sim2real-xsvc-evmod{label}-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_unless_missing(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    found = re.fullmatch(rf"(arn:[^:]+:sns:{re.escape(ctx.region)}:{re.escape(ctx.account)}:){re.escape(name)}", arn)
    assert found, f"CreateTopic answered an ARN that does not name topic {name}: {arn!r}"
    return arn, found.group(1)


def _topics(sns) -> set:
    return {t["TopicArn"] for page in sns.get_paginator("list_topics").paginate() for t in page["Topics"]}


def _subscription(docdb, name: str) -> dict:
    found = docdb.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert len(found) == 1, f"describing subscription {name} returned {found!r}"
    return found[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
