"""event-subscription-created-members-read-back-from-describe."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-created-members-read-back-from-describe"
GROUP = "event_subscriptions"
SERVICES = ["rds"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60.0))


def _describe(rds, name: str):
    """The subscription by name, or None once the service reports it not found."""
    try:
        return rds.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "SubscriptionNotFound":
            return None
        raise


def _delete_subscription(rds, name: str, budget_s: float) -> None:
    """Delete the subscription and wait until it no longer describes, so its topic can go."""
    _teardown(lambda: rds.delete_event_subscription(SubscriptionName=name), "SubscriptionNotFound")()
    deadline = time.monotonic() + budget_s
    while _describe(rds, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription still described {budget_s:.0f}s after its delete")
        time.sleep(2)


def _settled(rds, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        sub = _describe(rds, name)
        if sub is not None and sub["Status"] not in ("creating", "modifying"):
            return sub
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription never settled: {sub!r}")
        time.sleep(2)


def _listed(rds, name: str) -> list[dict]:
    rows = []
    for page in rds.get_paginator("describe_event_subscriptions").paginate():
        rows += [s for s in page["EventSubscriptionsList"] if s["CustSubscriptionId"] == name]
    return rows


def _expect(ctx, sub: dict, name: str, topic: str, source: str, cats: set, enabled: bool) -> None:
    got = {
        "CustSubscriptionId": sub["CustSubscriptionId"],
        "SnsTopicArn": sub["SnsTopicArn"],
        "SourceType": sub["SourceType"],
        "Enabled": sub["Enabled"],
        "EventCategoriesList": set(sub["EventCategoriesList"]),
        "SourceIdsList": sub.get("SourceIdsList", []),
        "CustomerAwsId": sub["CustomerAwsId"],
        "Status": sub["Status"],
    }
    want = {
        "CustSubscriptionId": name, "SnsTopicArn": topic, "SourceType": source,
        "Enabled": enabled, "EventCategoriesList": cats, "SourceIdsList": [],
        "CustomerAwsId": ctx.account, "Status": "active",
    }
    diff = {k: got[k] for k in want if got[k] != want[k]}
    assert not diff, f"subscription for {source} read back {diff!r}, expected {want!r}"
    arn = rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:es:{re.escape(name)}"
    assert re.fullmatch(arn, sub["EventSubscriptionArn"]), "EventSubscriptionArn has the wrong shape"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEventSubscriptions returns Enabled, SnsTopicArn, SourceType and categories exactly
    as each create set them, for a disabled and an enabled subscription on different topics.
    """
    rds = ctx.client("rds")
    sns = ctx.client("sns")
    cases = [("db-parameter-group", False), ("db-snapshot", True)]
    made = []
    for source, enabled in cases:
        topic_name = ctx.unique_name("sim2real-rdsevt")
        topic = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        topic_arn = topic["TopicArn"]
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
            topic_arn,
        ), "CreateTopic returned an ARN of the wrong shape"
        ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

        mapping = rds.describe_event_categories(SourceType=source)["EventCategoriesMapList"]
        assert [m["SourceType"] for m in mapping] == [source], f"categories map was {mapping!r}"
        cats = sorted(mapping[0]["EventCategories"])
        assert cats, f"no event categories listed for {source}"
        chosen = set(cats[:2])

        name = ctx.unique_name("sim2real-rdsevt")
        rds.create_event_subscription(
            SubscriptionName=name,
            SnsTopicArn=topic_arn,
            SourceType=source,
            EventCategories=sorted(chosen),
            Enabled=enabled,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: _delete_subscription(rds, n, _budget(ctx, 180)))
        made.append((name, topic_arn, source, chosen, enabled))

    for name, topic_arn, source, chosen, enabled in made:
        sub = _settled(rds, name, _budget(ctx, 180))
        _expect(ctx, sub, name, topic_arn, source, chosen, enabled)
        rows = _listed(rds, name)
        assert len(rows) == 1, f"the unfiltered listing held {len(rows)} rows for one subscription"
        _expect(ctx, rows[0], name, topic_arn, source, chosen, enabled)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
