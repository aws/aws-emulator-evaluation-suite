"""event-subscription-create-reads-back-categories-tags-and-arn."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-create-reads-back-categories-tags-and-arn"
GROUP = "representation"
SERVICES = ["dms", "sns", "sts"]

_GONE = "ResourceNotFoundFault"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _own_topic(ctx, sns, account: str, partition: str) -> str:
    """An SNS topic DMS may publish to, only on behalf of this account."""
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-dms-es-topic-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert arn.startswith(f"arn:{partition}:sns:{ctx.region}:{account}:"), (
        f"CreateTopic returned an ARN of unexpected shape: {arn!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "dms.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps(policy))
    return arn


def _delete_and_wait(ctx, dms, name: str) -> None:
    """Delete the subscription and poll until DMS no longer describes it."""
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event subscription {name!r} still described after its delete")
        time.sleep(2)


def _settled(ctx, dms, name: str) -> dict:
    """The subscription once its status leaves creating/modifying; raises if it never does."""
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        subs = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
        assert len(subs) == 1, f"describing {name!r} by name returned {len(subs)} subscriptions"
        if subs[0]["Status"] not in ("creating", "modifying"):
            return subs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription stayed {subs[0]['Status']!r} past the wait")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateEventSubscription echoes the requested topic, source type, categories and Enabled flag,
    and an independent describe, ARN filter and tag listing all read back the same subscription.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateEventSubscription.html
    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Events.html
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    caller = ctx.client("sts").get_caller_identity()
    account = caller["Account"]
    partition = caller["Arn"].split(":")[1]

    topic = _own_topic(ctx, sns, account, partition)
    name = ctx.unique_name("sim2real-dms-es-")
    categories = ["creation", "failure"]

    sent_at = datetime.now(timezone.utc)
    created = dms.create_event_subscription(
        SubscriptionName=name,
        SnsTopicArn=topic,
        SourceType="replication-task",
        EventCategories=categories,
        Enabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["EventSubscription"]
    ctx.on_cleanup(lambda n=name: _delete_and_wait(ctx, dms, n))

    assert created["CustSubscriptionId"] == name, (
        f"create echoed subscription id {created['CustSubscriptionId']!r}, expected the name sent"
    )
    assert created["CustomerAwsId"] == account, "create reported a CustomerAwsId other than the caller's"
    assert created["SnsTopicArn"] == topic, "create echoed a topic other than the one sent"
    assert created["SourceType"] == "replication-task", f"create echoed {created['SourceType']!r}"
    assert sorted(created["EventCategoriesList"]) == categories, (
        f"create echoed categories {created['EventCategoriesList']!r}, expected {categories!r}"
    )
    assert created["Enabled"] is False, f"create echoed Enabled={created['Enabled']!r}, expected False"
    assert created["Status"] in ("creating", "active"), f"create returned status {created['Status']!r}"

    sub = _settled(ctx, dms, name)
    assert sub["Status"] == "active", f"subscription on its own permitted topic settled {sub['Status']!r}"
    assert sub["SnsTopicArn"] == topic, "describe read back a topic other than the one created with"
    assert sub["SourceType"] == "replication-task", f"describe read back {sub['SourceType']!r}"
    assert sorted(sub["EventCategoriesList"]) == categories, (
        f"describe read back categories {sub['EventCategoriesList']!r}, expected {categories!r}"
    )
    assert sub["Enabled"] is False, f"describe read back Enabled={sub['Enabled']!r}, expected False"
    assert not sub.get("SourceIdsList"), f"no source ids were sent, yet describe lists {sub['SourceIdsList']!r}"
    stamp = datetime.fromisoformat(sub["SubscriptionCreationTime"])
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    skew = timedelta(minutes=10)
    assert sent_at - skew <= stamp <= datetime.now(timezone.utc) + skew, (
        f"SubscriptionCreationTime {sub['SubscriptionCreationTime']!r} is not the time of the create"
    )

    es_arn = f"arn:{partition}:dms:{ctx.region}:{account}:es:{name}"
    by_arn = dms.describe_event_subscriptions(
        Filters=[{"Name": "event-subscription-arn", "Values": [es_arn]}]
    )["EventSubscriptionsList"]
    assert [s["CustSubscriptionId"] for s in by_arn] == [name], (
        f"filtering by the subscription's es ARN returned {[s['CustSubscriptionId'] for s in by_arn]!r}"
    )

    listed = dms.list_tags_for_resource(ResourceArn=es_arn)["TagList"]
    pairs = {(t["Key"], t["Value"]) for t in listed}
    assert ("sim2real", CHECK) in pairs, f"the tag sent at create is not listed on the subscription: {pairs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
