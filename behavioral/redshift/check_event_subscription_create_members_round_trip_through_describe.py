"""event-subscription-create-members-round-trip-through-describe."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-create-members-round-trip-through-describe"
GROUP = "event-subscription"
SERVICES = ["redshift"]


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


def _own_subscriptions_by_tag(rs, key: str, value: str) -> list[str]:
    names: list[str] = []
    marker = None
    while True:
        kwargs = {"TagKeys": [key], "TagValues": [value]}
        if marker:
            kwargs["Marker"] = marker
        page = rs.describe_event_subscriptions(**kwargs)
        names.extend(s["CustSubscriptionId"] for s in page["EventSubscriptionsList"])
        marker = page.get("Marker")
        if not marker:
            return names


def _poll_status(rs, name: str, want: str, ctx) -> dict:
    """Read the subscription until its Status is ``want``; raise with the last one otherwise."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, left - 30.0 if left is not None else 120.0)
    while True:
        sub = rs.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"][0]
        if sub.get("Status") == want:
            return sub
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription Status stayed {sub.get('Status')!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An event subscription filtered to one parameter group reads back every member its create
    set, belongs to the caller's account, and a tag filter lists it only under its own value.
    """
    rs = ctx.client("redshift")
    sns = ctx.client("sns")
    topic_name = ctx.unique_name("sim2real-rs-evsub-topic-")
    group_name = ctx.unique_name("sim2real-rs-evsub-pg-")
    sub_name = ctx.unique_name("sim2real-rs-evsub-")
    marker_value = ctx.unique_name("mark-")

    topic_arn = sns.create_topic(
        Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))
    topic_shape = rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}"
    assert re.fullmatch(topic_shape, topic_arn), "topic ARN does not name the topic in this account"

    rs.create_cluster_parameter_group(
        ParameterGroupName=group_name,
        ParameterGroupFamily="redshift-1.0",
        Description="event source for a subscription",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group_name),
        "ClusterParameterGroupNotFound",
    ))

    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "lookup", "Value": marker_value}]
    created = rs.create_event_subscription(
        SubscriptionName=sub_name,
        SnsTopicArn=topic_arn,
        SourceType="cluster-parameter-group",
        SourceIds=[group_name],
        EventCategories=["configuration"],
        Severity="INFO",
        Enabled=False,
        Tags=tag_list,
    )["EventSubscription"]
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_event_subscription(SubscriptionName=sub_name), "SubscriptionNotFound"
    ))
    assert created["CustSubscriptionId"] == sub_name, "create echoed another subscription name"

    got = _poll_status(rs, sub_name, "active", ctx)
    checks = {
        "CustSubscriptionId": (got["CustSubscriptionId"], sub_name),
        "CustomerAwsId": (got.get("CustomerAwsId"), ctx.account),
        "SnsTopicArn": (got.get("SnsTopicArn"), topic_arn),
        "SourceType": (got.get("SourceType"), "cluster-parameter-group"),
        "SourceIdsList": (got.get("SourceIdsList"), [group_name]),
        "EventCategoriesList": (got.get("EventCategoriesList"), ["configuration"]),
        "Severity": (got.get("Severity"), "INFO"),
        "Enabled": (got.get("Enabled"), False),
        "Tags": (
            {t["Key"]: t["Value"] for t in got.get("Tags", [])},
            {t["Key"]: t["Value"] for t in tag_list},
        ),
    }
    drift = {k: v for k, v in checks.items() if v[0] != v[1]}
    assert not drift, f"members read back differently from the create (got, sent): {drift!r}"

    by_tag = _own_subscriptions_by_tag(rs, "lookup", marker_value)
    assert by_tag == [sub_name], (
        f"filtering by the subscription's unique tag value returned {len(by_tag)} "
        f"subscription(s), own one included: {sub_name in by_tag}"
    )
    other = _own_subscriptions_by_tag(rs, "lookup", ctx.unique_name("mark-"))
    assert sub_name not in other, "a tag-value filter the subscription does not carry listed it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
