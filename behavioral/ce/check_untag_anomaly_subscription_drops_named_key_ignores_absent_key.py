"""untag-anomaly-subscription-drops-named-key-ignores-absent-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-anomaly-subscription-drops-named-key-ignores-absent-key"
GROUP = "tagging"
SERVICES = ["ce"]

_SUB_ARN = re.compile(
    r"^arn:aws:ce::[0-9]{12}:anomalysubscription/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_MON_ARN = re.compile(
    r"^arn:aws:ce::[0-9]{12}:anomalymonitor/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_ALERT_LEVEL = {
    "Dimensions": {
        "Key": "ANOMALY_TOTAL_IMPACT_ABSOLUTE",
        "Values": ["250"],
        "MatchOptions": ["GREATER_THAN_OR_EQUAL"],
    }
}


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_map(ce, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in ce.list_tags_for_resource(ResourceArn=arn)["ResourceTags"]}


def _tags_become(ce, ctx, arn: str, want: dict) -> dict:
    """Poll ListTagsForResource until it equals ``want``; raise quoting the last read."""
    deadline = time.monotonic() + max(15.0, min(60.0, (ctx.time_left() or 900.0) - 30.0))
    while True:
        got = _tag_map(ce, arn)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on the subscription read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource on an anomaly subscription removes exactly the named key, answers an empty 200,
    ignores a key the subscription never had (bounded by a later tag write that converges), and
    leaves the subscription itself unchanged.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_UntagResource.html
    """
    ce = ctx.client("ce")
    marker = {"Key": "sim2real", "Value": CHECK}

    monitor_arn = ce.create_anomaly_monitor(
        AnomalyMonitor={
            "MonitorName": ctx.unique_name("sim2real-ce-untag-mon-"),
            "MonitorType": "DIMENSIONAL",
            "MonitorDimension": "SERVICE",
        },
        ResourceTags=[marker],
    )["MonitorArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=monitor_arn: ce.delete_anomaly_monitor(MonitorArn=arn), "UnknownMonitorException"
    ))
    assert _MON_ARN.match(monitor_arn), f"monitor ARN has an unexpected shape: {monitor_arn!r}"

    sub_name = ctx.unique_name("sim2real-ce-untag-sub-")
    sub_arn = ce.create_anomaly_subscription(
        AnomalySubscription={
            "SubscriptionName": sub_name,
            "MonitorArnList": [monitor_arn],
            "Subscribers": [{"Type": "EMAIL", "Address": "cost-alerts@example.com"}],
            "Frequency": "DAILY",
            "ThresholdExpression": _ALERT_LEVEL,
        },
        ResourceTags=[marker, {"Key": "Keep", "Value": "yes"}, {"Key": "RemoveMe", "Value": "x"}],
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=sub_arn: ce.delete_anomaly_subscription(SubscriptionArn=arn),
        "UnknownSubscriptionException",
    ))
    assert _SUB_ARN.match(sub_arn), f"subscription ARN has an unexpected shape: {sub_arn!r}"

    _tags_become(ce, ctx, sub_arn, {"sim2real": CHECK, "Keep": "yes", "RemoveMe": "x"})

    removed = ce.untag_resource(ResourceArn=sub_arn, ResourceTagKeys=["RemoveMe"])
    status = removed["ResponseMetadata"]["HTTPStatusCode"]
    members = sorted(k for k in removed if k != "ResponseMetadata")
    assert status == 200, f"UntagResource answered HTTP {status!r}, expected 200"
    assert members == [], f"UntagResource returned members {members!r}, expected an empty body"

    remaining = {"sim2real": CHECK, "Keep": "yes"}
    _tags_become(ce, ctx, sub_arn, remaining)

    absent = ce.untag_resource(ResourceArn=sub_arn, ResourceTagKeys=["NeverAttached"])
    status = absent["ResponseMetadata"]["HTTPStatusCode"]
    members = sorted(k for k in absent if k != "ResponseMetadata")
    assert status == 200, f"untagging an absent key answered HTTP {status!r}, expected 200"
    assert members == [], f"untagging an absent key returned members {members!r}"
    # A later tag write bounds the no-op: once it is visible, the absent-key untag is too.
    ce.tag_resource(ResourceArn=sub_arn, ResourceTags=[{"Key": "Later", "Value": "1"}])
    _tags_become(ce, ctx, sub_arn, {**remaining, "Later": "1"})

    subs = ce.get_anomaly_subscriptions(SubscriptionArnList=[sub_arn])["AnomalySubscriptions"]
    assert len(subs) == 1, f"reading the subscription by ARN returned {len(subs)} entries"
    sub = subs[0]
    assert sub["SubscriptionName"] == sub_name, f"name read back as {sub['SubscriptionName']!r}"
    assert sub["Frequency"] == "DAILY", f"frequency read back as {sub['Frequency']!r}"
    assert sub["MonitorArnList"] == [monitor_arn], "the subscription's monitor list changed"
    subscribers = [(s["Type"], s["Address"]) for s in sub["Subscribers"]]
    assert subscribers == [("EMAIL", "cost-alerts@example.com")], (
        f"subscribers read back as {subscribers!r}"
    )

    ce.delete_anomaly_subscription(SubscriptionArn=sub_arn)
    got = _refusal(lambda: ce.untag_resource(ResourceArn=sub_arn, ResourceTagKeys=["Keep"]))
    assert got == ("ResourceNotFoundException", "Resource not found"), (
        f"untagging the deleted subscription answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
