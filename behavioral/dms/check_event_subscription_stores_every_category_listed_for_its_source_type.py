"""event-subscription-stores-every-category-listed-for-its-source-type."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-stores-every-category-listed-for-its-source-type"
GROUP = "event-subscriptions"
SERVICES = ["dms", "sns"]

_SOURCE_TYPES = ("replication-instance", "replication-task")
_GONE = "No Event Subscriptions found matching provided filters"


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled(ctx, dms, name: str) -> dict:
    """The subscription once its status reads active, polled under the check's budget."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 90.0)
    while True:
        sub = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"][0]
        if sub["Status"] == "active":
            return sub
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription status stayed {sub['Status']!r}, never 'active'")
        time.sleep(2)


def _delete_until_gone(ctx, dms, name: str) -> None:
    """Delete the subscription and wait until a read no longer finds it."""
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundFault":
            raise
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 30.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event subscription {name} still readable after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subscription stores exactly the categories it names, for each source type: every listed
    category, or a single one of them; a deleted subscription is no longer readable.
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    label = [{"Key": "sim2real", "Value": CHECK}]

    groups = dms.describe_event_categories()["EventCategoryGroupList"]
    listed = {g["SourceType"]: set(g["EventCategories"]) for g in groups}
    assert set(_SOURCE_TYPES) <= set(listed), f"source types listed: {sorted(listed)!r}"
    for source_type in _SOURCE_TYPES:
        assert listed[source_type], f"no categories listed for {source_type!r}"
        scoped = dms.describe_event_categories(SourceType=source_type)["EventCategoryGroupList"]
        assert [g["SourceType"] for g in scoped] == [source_type], (
            f"a {source_type!r} filter returned groups for {[g['SourceType'] for g in scoped]!r}"
        )
        assert set(scoped[0]["EventCategories"]) == listed[source_type], (
            f"filtered {source_type!r} categories {sorted(scoped[0]['EventCategories'])!r} differ "
            f"from the unfiltered listing {sorted(listed[source_type])!r}"
        )

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-behav-dms-evt-"), Tags=label)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda arn=topic: sns.delete_topic(TopicArn=arn), "NotFound"))

    for source_type in _SOURCE_TYPES:
        every = sorted(listed[source_type])
        assert len(every) >= 2, f"{source_type!r} lists {every!r}, too few for a strict subset"
        cases = (("sim2real-behav-dms-all-", every), ("sim2real-behav-dms-one-", every[-1:]))
        for prefix, wanted in cases:
            name = ctx.unique_name(prefix)
            created = dms.create_event_subscription(
                SubscriptionName=name, SnsTopicArn=topic, SourceType=source_type,
                EventCategories=wanted, Enabled=False, Tags=label,
            )["EventSubscription"]
            ctx.on_cleanup(lambda n=name: _delete_until_gone(ctx, dms, n))
            assert created["CustSubscriptionId"] == name, (
                f"create echoed subscription id {created['CustSubscriptionId']!r}, expected {name!r}"
            )

            stored = _settled(ctx, dms, name)
            assert stored["SourceType"] == source_type, (
                f"stored source type {stored['SourceType']!r}, expected {source_type!r}"
            )
            assert sorted(stored["EventCategoriesList"]) == wanted, (
                f"{source_type!r} subscription stored categories "
                f"{sorted(stored['EventCategoriesList'])!r}, expected exactly {wanted!r}"
            )
            assert stored["Enabled"] is False, f"stored Enabled {stored['Enabled']!r}, expected False"
            assert stored["SnsTopicArn"] == topic, "stored topic ARN differs from the topic subscribed"

            _delete_until_gone(ctx, dms, name)
            got = _refusal(lambda n=name: dms.describe_event_subscriptions(SubscriptionName=n))
            assert got == ("ResourceNotFoundFault", _GONE), f"read after delete gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
