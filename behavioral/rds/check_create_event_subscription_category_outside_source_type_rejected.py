"""create-event-subscription-category-outside-source-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-subscription-category-outside-source-type-rejected"
GROUP = "event_subscriptions"
SERVICES = ["rds"]

_SOURCE = "db-parameter-group"
_OTHER = "db-instance"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60.0))


def _describe(rds, name: str):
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


def _categories(rds, source: str) -> set[str]:
    mapping = rds.describe_event_categories(SourceType=source)["EventCategoriesMapList"]
    assert [m["SourceType"] for m in mapping] == [source], f"categories map was {mapping!r}"
    return set(mapping[0]["EventCategories"])


def _create(rds, name: str, topic_arn: str, category: str):
    return lambda: rds.create_event_subscription(
        SubscriptionName=name,
        SnsTopicArn=topic_arn,
        SourceType=_SOURCE,
        EventCategories=[category],
        Enabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subscription naming an event category that exists only for another source type is refused
    with SubscriptionCategoryNotFound and not created; the same call with a valid category succeeds.
    """
    rds = ctx.client("rds")
    sns = ctx.client("sns")
    valid = _categories(rds, _SOURCE)
    foreign = sorted(_categories(rds, _OTHER) - valid)
    assert valid and foreign, f"{_SOURCE} categories {sorted(valid)!r}, only-{_OTHER} {foreign!r}"
    good, bad = sorted(valid)[0], foreign[0]

    topic_name = ctx.unique_name("sim2real-rdscat")
    topic_arn = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "TopicArn"
    ]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
        topic_arn,
    ), "CreateTopic returned an ARN of the wrong shape"
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    control = ctx.unique_name("sim2real-rdscat")
    _create(rds, control, topic_arn, good)()
    ctx.on_cleanup(lambda: _delete_subscription(rds, control, _budget(ctx, 180)))

    name = ctx.unique_name("sim2real-rdscat")
    ctx.on_cleanup(lambda: _delete_subscription(rds, name, _budget(ctx, 180)))
    got = _refusal(_create(rds, name, topic_arn, bad))
    assert got[0] == "SubscriptionCategoryNotFound", f"category {bad!r} on {_SOURCE} gave {got[0]!r}"
    assert bad in got[1], f"the refusal message did not name category {bad!r}"
    refused = got[1].replace(bad, "<category>")
    assert refused == "Category : <category> not found for source type db-parameter-group.", (
        f"the refusal message, category masked, read {refused!r}"
    )
    absent = _refusal(lambda: rds.describe_event_subscriptions(SubscriptionName=name))
    assert absent[0] == "SubscriptionNotFound", f"the refused subscription gave {absent[0]!r}"
    assert name in absent[1], "the not-found message did not name the subscription"
    missing = absent[1].replace(name, "<name>")
    assert missing == "Event Subscription <name> not found.", (
        f"the not-found message, subscription name masked, read {missing!r}"
    )

    made = _create(rds, name, topic_arn, good)()["EventSubscription"]
    assert made["EventCategoriesList"] == [good], (
        f"the valid retry stored categories {made['EventCategoriesList']!r}"
    )
    for sub_name in (control, name):
        sub = _describe(rds, sub_name)
        assert sub is not None and sub["EventCategoriesList"] == [good], (
            f"subscription with category {good!r} described as {sub!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
