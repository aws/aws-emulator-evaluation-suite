"""event-subscription-modify-retargets-then-partial-update-keeps-settings."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-modify-retargets-then-partial-update-keeps-settings"
GROUP = "representation"
SERVICES = ["dms", "sns", "sts"]

_MISSING = "ResourceNotFoundFault"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the resource's own not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _topic(ctx, sns, account: str, label: str) -> str:
    """A topic of this check's own, publishable by DMS for this account alone."""
    arn = sns.create_topic(
        Name=ctx.unique_name(f"sim2real-dms-{label}-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert arn.split(":")[2:5] == ["sns", ctx.region, account], f"topic ARN has unexpected shape: {arn!r}"
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "dms.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps(doc))
    return arn


def _remove(ctx, dms, name: str) -> None:
    """Delete the subscription, then poll until a describe by name no longer finds it."""
    try:
        dms.delete_event_subscription(SubscriptionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        try:
            dms.describe_event_subscriptions(SubscriptionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _MISSING:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription {name!r} is still described after delete")
        time.sleep(2)


def _read_when_settled(ctx, dms, name: str) -> dict:
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        found = dms.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
        assert len(found) == 1, f"describe by name returned {len(found)} subscriptions, expected 1"
        if found[0]["Status"] not in ("creating", "modifying"):
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription still {found[0]['Status']!r} when the wait ran out")
        time.sleep(2)


def _summary(sub: dict) -> tuple:
    return (sub["SnsTopicArn"], sub["SourceType"], sorted(sub["EventCategoriesList"]), sub["Enabled"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyEventSubscription moves a subscription to another topic, source type and categories and
    disables it; a later call naming only Enabled flips that flag and leaves every other setting.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_ModifyEventSubscription.html
    """
    dms = ctx.client("dms")
    sns = ctx.client("sns")
    account = ctx.client("sts").get_caller_identity()["Account"]

    first = _topic(ctx, sns, account, "first")
    second = _topic(ctx, sns, account, "second")
    name = ctx.unique_name("sim2real-dms-esmod-")

    dms.create_event_subscription(
        SubscriptionName=name,
        SnsTopicArn=first,
        SourceType="replication-instance",
        EventCategories=["low storage"],
        Enabled=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove(ctx, dms, n))
    before = _read_when_settled(ctx, dms, name)
    assert _summary(before) == (first, "replication-instance", ["low storage"], True), (
        f"the created subscription read back as {_summary(before)[1:]!r}"
    )

    modified = dms.modify_event_subscription(
        SubscriptionName=name,
        SnsTopicArn=second,
        SourceType="replication-task",
        EventCategories=["state change"],
        Enabled=False,
    )["EventSubscription"]
    assert modified["CustSubscriptionId"] == name, (
        f"modify echoed subscription id {modified['CustSubscriptionId']!r}"
    )
    assert modified["SnsTopicArn"] == second, "modify echoed a topic other than the new one"
    assert modified["SourceType"] == "replication-task", f"modify echoed {modified['SourceType']!r}"
    assert sorted(modified["EventCategoriesList"]) == ["state change"], (
        f"modify echoed categories {modified['EventCategoriesList']!r}"
    )
    assert modified["Enabled"] is False, f"modify echoed Enabled={modified['Enabled']!r}"

    after = _read_when_settled(ctx, dms, name)
    assert after["Status"] == "active", f"the modified subscription settled {after['Status']!r}"
    assert _summary(after) == (second, "replication-task", ["state change"], False), (
        f"describe after modify read {_summary(after)[1:]!r}; topic moved: {after['SnsTopicArn'] == second}"
    )

    dms.modify_event_subscription(SubscriptionName=name, Enabled=True)
    final = _read_when_settled(ctx, dms, name)
    assert final["Enabled"] is True, f"modifying only Enabled left it {final['Enabled']!r}"
    assert _summary(final)[:3] == (second, "replication-task", ["state change"]), (
        f"a modify naming only Enabled changed other settings: {_summary(final)[1:3]!r}, "
        f"topic kept: {final['SnsTopicArn'] == second}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
