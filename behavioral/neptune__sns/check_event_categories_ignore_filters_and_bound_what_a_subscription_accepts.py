"""event-categories-ignore-filters-and-bound-what-a-subscription-accepts."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-categories-ignore-filters-and-bound-what-a-subscription-accepts"
GROUP = "event-subscriptions"
SERVICES = ["neptune", "sns"]

_TAG = [{"Key": "sim2real", "Value": "neptune-sns-categories"}]
_SOURCE = "db-parameter-group"


def _undo(call, *missing: str):
    """Teardown that swallows only the resource's own not-found codes."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` from a refused ``call``; an accepted one fails with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {answer!r}")


def _by_source(answer: dict) -> dict:
    """SourceType -> sorted categories of one DescribeEventCategories answer."""
    return {m["SourceType"]: sorted(m["EventCategories"]) for m in answer["EventCategoriesMapList"]}


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEventCategories ignores Filters, and the categories it lists for a source type are
    what CreateEventSubscription accepts for an SNS topic; another type's category, or a topic SNS
    does not hold, is refused.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/api-events.html
    """
    sns = ctx.client("sns")
    nep = ctx.client("neptune")

    everything = _by_source(nep.describe_event_categories())
    filtered = _by_source(nep.describe_event_categories(
        Filters=[{"Name": "source-type", "Values": ["db-instance"]}]))
    assert filtered == everything, (
        f"a source-type filter narrowed the listing to {sorted(filtered)!r} "
        f"from {sorted(everything)!r}"
    )
    assert _SOURCE in everything and "db-instance" in everything, (
        f"the listing names no {_SOURCE!r} or db-instance entry: {sorted(everything)!r}"
    )

    scoped = _by_source(nep.describe_event_categories(SourceType=_SOURCE))
    scoped_filtered = _by_source(nep.describe_event_categories(
        SourceType=_SOURCE, Filters=[{"Name": "event-category", "Values": ["no-such-category"]}]))
    assert scoped == scoped_filtered == {_SOURCE: everything[_SOURCE]}, (
        f"scoped listing {scoped!r}, with a filter {scoped_filtered!r}, "
        f"unscoped entry {everything[_SOURCE]!r}"
    )

    allowed = everything[_SOURCE]
    foreign = sorted(set(everything["db-instance"]) - set(allowed))
    assert allowed and foreign, (
        f"{_SOURCE} lists {allowed!r} and db-instance adds nothing beyond it: {foreign!r}"
    )

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-cat"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))

    sub = ctx.unique_name("sim2real-xsvc-cat-ok")
    nep.create_event_subscription(SubscriptionName=sub, SnsTopicArn=topic, SourceType=_SOURCE,
                                  EventCategories=allowed, Tags=_TAG)
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=sub),
                         "SubscriptionNotFound"))
    stored = nep.describe_event_subscriptions(SubscriptionName=sub)["EventSubscriptionsList"]
    assert [sorted(s.get("EventCategoriesList", [])) for s in stored] == [allowed], (
        f"the subscription stored categories {stored!r}, expected {allowed!r}"
    )

    refused = ctx.unique_name("sim2real-xsvc-cat-bad")
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=refused),
                         "SubscriptionNotFound"))
    got = _refusal(lambda: nep.create_event_subscription(
        SubscriptionName=refused, SnsTopicArn=topic, SourceType=_SOURCE,
        EventCategories=[foreign[0]], Tags=_TAG))
    assert got == ("SubscriptionCategoryNotFound",
                   f"Category : {foreign[0]} not found for source type {_SOURCE}."), (
        f"a db-instance-only category on a {_SOURCE} subscription answered {got!r}"
    )
    absent = _refusal(lambda: nep.describe_event_subscriptions(SubscriptionName=refused))
    assert absent == ("SubscriptionNotFound", f"Event Subscription {refused} not found."), (
        f"the refused create left a readable subscription: {absent!r}"
    )

    unheld = f"{topic.rsplit(':', 1)[0]}:{ctx.unique_name('sim2real-xsvc-cat-none')}"
    unknown = _refusal(lambda: sns.get_topic_attributes(TopicArn=unheld))
    assert unknown == ("NotFound", "Topic does not exist"), (
        f"SNS answered {unknown!r} for a topic it never created"
    )
    orphan = ctx.unique_name("sim2real-xsvc-cat-orphan")
    ctx.on_cleanup(_undo(lambda: nep.delete_event_subscription(SubscriptionName=orphan),
                         "SubscriptionNotFound"))
    got = _refusal(lambda: nep.create_event_subscription(
        SubscriptionName=orphan, SnsTopicArn=unheld, SourceType=_SOURCE,
        EventCategories=allowed, Tags=_TAG))
    assert got == ("SNSTopicArnNotFound",
                   f"Failed to create Subscription because of Topic {unheld} Not Found."), (
        f"valid categories on a topic SNS does not hold answered {got!r}"
    )
    absent = _refusal(lambda: nep.describe_event_subscriptions(SubscriptionName=orphan))
    assert absent == ("SubscriptionNotFound", f"Event Subscription {orphan} not found."), (
        f"the refused create left a readable subscription: {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
