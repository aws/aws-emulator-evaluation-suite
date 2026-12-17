"""create-anomaly-subscription-reserved-tag-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-anomaly-subscription-reserved-tag-key-rejected"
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


def _names_on_monitor(ce, monitor_arn: str) -> dict:
    """Subscription name -> ARN for every subscription attached to ``monitor_arn``, all pages."""
    found: dict = {}
    kwargs = {"MonitorArn": monitor_arn}
    for _ in range(20):
        page = ce.get_anomaly_subscriptions(**kwargs)
        for s in page["AnomalySubscriptions"]:
            found[s["SubscriptionName"]] = s["SubscriptionArn"]
        token = page.get("NextPageToken")
        if not token:
            return found
        kwargs["NextPageToken"] = token
    raise AssertionError("GetAnomalySubscriptions kept paging past 20 pages")


def _subscription(name: str, monitor_arn: str) -> dict:
    return {
        "SubscriptionName": name,
        "MonitorArnList": [monitor_arn],
        "Subscribers": [{"Type": "EMAIL", "Address": "spend-watch@example.com"}],
        "Frequency": "WEEKLY",
        "ThresholdExpression": {
            "Dimensions": {
                "Key": "ANOMALY_TOTAL_IMPACT_PERCENTAGE",
                "Values": ["40"],
                "MatchOptions": ["GREATER_THAN_OR_EQUAL"],
            }
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAnomalySubscription refuses a ResourceTags key under the reserved aws: prefix and stores
    no subscription, while the same request with an unprefixed key creates it with that tag.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_CreateAnomalySubscription.html
    """
    ce = ctx.client("ce")
    marker = {"Key": "sim2real", "Value": CHECK}

    monitor_arn = ce.create_anomaly_monitor(
        AnomalyMonitor={
            "MonitorName": ctx.unique_name("sim2real-ce-rsvtag-mon-"),
            "MonitorType": "DIMENSIONAL",
            "MonitorDimension": "SERVICE",
        },
        ResourceTags=[marker],
    )["MonitorArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=monitor_arn: ce.delete_anomaly_monitor(MonitorArn=arn), "UnknownMonitorException"
    ))
    assert _MON_ARN.match(monitor_arn), f"monitor ARN has an unexpected shape: {monitor_arn!r}"

    refused_name = ctx.unique_name("sim2real-ce-rsvtag-no-")
    try:
        accepted = ce.create_anomaly_subscription(
            AnomalySubscription=_subscription(refused_name, monitor_arn),
            ResourceTags=[marker, {"Key": "aws:team", "Value": "finance"}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        leaked = accepted["SubscriptionArn"]
        ctx.on_cleanup(_teardown(
            lambda arn=leaked: ce.delete_anomaly_subscription(SubscriptionArn=arn),
            "UnknownSubscriptionException",
        ))
        raise AssertionError(f"a tag key under the aws: prefix was accepted: {accepted!r}")
    assert got == ("ValidationException", "System tags cannot be added/updated by requester"), (
        f"the reserved tag key was refused with {got!r}"
    )

    control_name = ctx.unique_name("sim2real-ce-rsvtag-ok-")
    control_arn = ce.create_anomaly_subscription(
        AnomalySubscription=_subscription(control_name, monitor_arn),
        ResourceTags=[marker, {"Key": "team", "Value": "finance"}],
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=control_arn: ce.delete_anomaly_subscription(SubscriptionArn=arn),
        "UnknownSubscriptionException",
    ))
    assert _SUB_ARN.match(control_arn), f"subscription ARN has an unexpected shape: {control_arn!r}"

    deadline = time.monotonic() + max(15.0, min(60.0, (ctx.time_left() or 900.0) - 30.0))
    while True:
        on_monitor = _names_on_monitor(ce, monitor_arn)
        if control_name in on_monitor:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted subscription never listed on its monitor: {sorted(on_monitor)!r}")
        time.sleep(2)
    assert on_monitor[control_name] == control_arn, "the monitor lists the control under another ARN"
    assert refused_name not in on_monitor, "the refused create left a subscription on the monitor"
    assert len(on_monitor) == 1, f"the monitor holds {len(on_monitor)} subscriptions, expected 1"

    control_tags = {
        t["Key"]: t["Value"] for t in ce.list_tags_for_resource(ResourceArn=control_arn)["ResourceTags"]
    }
    assert control_tags == {"sim2real": CHECK, "team": "finance"}, (
        f"the accepted subscription carries tags {control_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
