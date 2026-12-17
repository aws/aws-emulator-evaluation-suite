"""describe-event-subscriptions-tag-filters-select-by-key-value-and-pair."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-event-subscriptions-tag-filters-select-by-key-value-and-pair"
GROUP = "event-subscription"
SERVICES = ["redshift"]


def _remover(delete, gone: str):
    def remove() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise
    return remove


def _matching(rs, **filters) -> set[str]:
    """Names of every subscription the filters select, following the marker to the last page."""
    names: set[str] = set()
    for page in rs.get_paginator("describe_event_subscriptions").paginate(**filters):
        names.update(s["CustSubscriptionId"] for s in page["EventSubscriptionsList"])
    return names


def _expect_selection(rs, filters: dict, want: set[str], case: str, alias: dict) -> None:
    """Poll the filtered listing until it equals ``want``; raise naming the case when it never does."""
    deadline = time.monotonic() + 60
    while True:
        got = _matching(rs, **filters)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"filter {case!r} selected {sorted(alias.get(n, 'other') for n in got)!r}, "
                f"expected {sorted(alias[n] for n in want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEventSubscriptions selects by any listed tag key or any listed tag value, and given
    both it selects a subscription only when one tag pairs a listed key with a listed value.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeEventSubscriptions.html
    """
    rs = ctx.client("redshift")
    sns = ctx.client("sns")
    mark = {"Key": "purpose", "Value": ctx.unique_name("mark-")}

    topic = sns.create_topic(Name=ctx.unique_name(), Tags=[mark])["TopicArn"]
    ctx.on_cleanup(_remover(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    team, stage = ctx.unique_name("team-"), ctx.unique_name("stage-")
    red, blue = ctx.unique_name("red-"), ctx.unique_name("blue-")
    layout = {"first": (team, red), "second": (stage, blue), "third": (team, blue)}
    alias = {}
    named = {}
    for label, (key, value) in layout.items():
        sub = ctx.unique_name()
        rs.create_event_subscription(
            SubscriptionName=sub,
            SnsTopicArn=topic,
            SourceType="cluster",
            Severity="INFO",
            Tags=[{"Key": key, "Value": value}, mark],
        )
        ctx.on_cleanup(_remover(
            lambda s=sub: rs.delete_event_subscription(SubscriptionName=s), "SubscriptionNotFound"
        ))
        alias[sub] = label
        named[label] = sub

    expectations = [
        ("one key", {"TagKeys": [team]}, {"first", "third"}),
        ("both keys", {"TagKeys": [team, stage]}, {"first", "second", "third"}),
        ("one value", {"TagValues": [blue]}, {"second", "third"}),
        ("either value", {"TagValues": [red, blue]}, {"first", "second", "third"}),
        ("key and its own value", {"TagKeys": [team], "TagValues": [red]}, {"first"}),
        ("key and another tag's value", {"TagKeys": [stage], "TagValues": [red]}, set()),
        ("key and value on two tags of one subscription",
         {"TagKeys": [team], "TagValues": [mark["Value"]]}, set()),
    ]
    for case, filters, labels in expectations:
        _expect_selection(rs, filters, {named[x] for x in labels}, case, alias)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
