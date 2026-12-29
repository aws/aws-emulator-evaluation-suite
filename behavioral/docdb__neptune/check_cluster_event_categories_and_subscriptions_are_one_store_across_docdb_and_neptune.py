"""cluster-event-categories-and-subscriptions-are-one-store-across-docdb-and-neptune."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-event-categories-and-subscriptions-are-one-store-across-docdb-and-neptune"
GROUP = "event-subscriptions"
SERVICES = ["docdb", "neptune"]

_LABEL = [{"Key": "sim2real", "Value": "docdb-neptune-event-categories"}]
_DOCUMENTED = {"notification", "failure", "maintenance", "failover"}


def _forgiving(undo, *gone_codes: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` answers; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


def _categories(client, source_type: str, **extra) -> dict:
    """SourceType -> set of categories, from one DescribeEventCategories answer."""
    reply = client.describe_event_categories(SourceType=source_type, **extra)
    return {m["SourceType"]: set(m["EventCategories"]) for m in reply["EventCategoriesMapList"]}


def _seen_by(client, name: str, budget_s: float) -> dict:
    """The subscription ``name`` as ``client`` lists it, polled until it shows."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return client.describe_event_subscriptions(SubscriptionName=name)[
                "EventSubscriptionsList"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "SubscriptionNotFound":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"subscription {name!r} never became readable") from exc
        time.sleep(2)


def _absent_from(client, name: str, budget_s: float) -> tuple[str, str]:
    """The not-found answer ``client`` gives for ``name``, polled until the delete shows."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            client.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription {name!r} still listed after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """DocumentDB and Neptune list the same db-cluster event categories, a superset of the four
    the DocumentDB guide shows; a subscription made through one API is read and deleted through
    the other, and a db-instance-only category is refused with SubscriptionCategoryNotFound.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/managing-events.html
    """
    doc = ctx.client("docdb")
    nep = ctx.client("neptune")
    sns = ctx.client("sns")
    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    from_doc = _categories(doc, "db-cluster")
    from_nep = _categories(nep, "db-cluster")
    narrowed = _categories(doc, "db-cluster", Filters=[{"Name": "engine", "Values": ["docdb"]}])
    assert set(from_doc) == {"db-cluster"}, f"DocumentDB scoped listing keyed {sorted(from_doc)!r}"
    cluster_cats = from_doc["db-cluster"]
    assert from_nep == from_doc, (
        f"Neptune lists db-cluster categories {sorted(from_nep.get('db-cluster', []))!r}, "
        f"DocumentDB {sorted(cluster_cats)!r}"
    )
    assert narrowed == from_doc, (
        f"an engine=docdb filter changed the listing to {narrowed!r} from {from_doc!r}"
    )
    assert _DOCUMENTED < cluster_cats, (
        f"db-cluster categories {sorted(cluster_cats)!r} are not a strict superset of "
        f"{sorted(_DOCUMENTED)!r}"
    )
    instance_cats = _categories(doc, "db-instance")["db-instance"]
    instance_only = sorted(instance_cats - cluster_cats)
    assert instance_only, f"db-instance adds no category beyond db-cluster: {sorted(instance_cats)!r}"

    topic_name = ctx.unique_name("sim2real-xsvc-evcat")
    topic = sns.create_topic(Name=topic_name, Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(lambda t=topic: sns.delete_topic(TopicArn=t))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"{re.escape(topic_name)}", topic), f"CreateTopic answered {topic!r}"

    chosen = sorted(cluster_cats - _DOCUMENTED)
    shared = ctx.unique_name("sim2real-xsvc-evcat-sub")
    ctx.on_cleanup(_forgiving(lambda n=shared: doc.delete_event_subscription(SubscriptionName=n),
                              "SubscriptionNotFound"))
    made = doc.create_event_subscription(
        SubscriptionName=shared, SnsTopicArn=topic, SourceType="db-cluster",
        EventCategories=chosen, Enabled=True, Tags=_LABEL)["EventSubscription"]
    assert made["CustSubscriptionId"] == shared, f"create answered {made['CustSubscriptionId']!r}"

    via_nep = _seen_by(nep, shared, wait_s)
    assert (via_nep["SourceType"], set(via_nep.get("EventCategoriesList", [])),
            via_nep["SnsTopicArn"]) == ("db-cluster", set(chosen), topic), (
        f"Neptune reads the DocumentDB subscription as {via_nep!r}; expected db-cluster, "
        f"{chosen!r} on the check's topic"
    )

    stray = ctx.unique_name("sim2real-xsvc-evcat-bad")
    ctx.on_cleanup(_forgiving(lambda n=stray: doc.delete_event_subscription(SubscriptionName=n),
                              "SubscriptionNotFound"))
    got = _refused(lambda: doc.create_event_subscription(
        SubscriptionName=stray, SnsTopicArn=topic, SourceType="db-cluster",
        EventCategories=[instance_only[0]], Tags=_LABEL))
    assert got == ("SubscriptionCategoryNotFound",
                   f"Category : {instance_only[0]} not found for source type db-cluster."), (
        f"a db-instance-only category on a db-cluster subscription answered {got!r}"
    )
    missing = _refused(lambda: nep.describe_event_subscriptions(SubscriptionName=stray))
    assert missing == ("SubscriptionNotFound", f"Event Subscription {stray} not found."), (
        f"the refused subscription reads through Neptune as {missing!r}"
    )

    nep.delete_event_subscription(SubscriptionName=shared)
    after = _absent_from(doc, shared, wait_s)
    assert after == ("SubscriptionNotFound", f"Event Subscription {shared} not found."), (
        f"after a Neptune delete DocumentDB answers {after!r} for the subscription"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
