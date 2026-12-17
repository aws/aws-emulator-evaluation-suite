"""monitoring-subscription-disabled-create-over-enabled-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitoring-subscription-disabled-create-over-enabled-rejected"
GROUP = "monitoring-subscriptions"
SERVICES = ["cloudfront"]

_ORIGIN_ID = "metrics-origin"
_EXISTS = "A monitoring subscription already exists for this distribution"
_NO_SUBSCRIPTION = "The monitoring subscription does not exist."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _subscription(status: str) -> dict:
    return {"RealtimeMetricsSubscriptionConfig": {"RealtimeMetricsSubscriptionStatus": status}}


def _status_of(response: dict) -> str:
    return response["MonitoringSubscription"]["RealtimeMetricsSubscriptionConfig"][
        "RealtimeMetricsSubscriptionStatus"
    ]


def _distribution_config(caller_ref: str) -> dict:
    """A distribution created disabled, so it never serves and its origin is never fetched."""
    return {
        "CallerReference": caller_ref,
        "Comment": "carries additional metrics only",
        "Enabled": False,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": _ORIGIN_ID,
                    "DomainName": "origin.example.com",
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": _ORIGIN_ID,
            "ViewerProtocolPolicy": "redirect-to-https",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def _delete_distribution(cf, dist_id: str, budget_s: float = 1500.0) -> None:
    """Wait for the disabled distribution to finish deploying, delete it, and wait until it is gone."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            got = cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if got["Distribution"]["Status"] == "Deployed":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {got['Distribution']['Status']!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    try:
        cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise
    pause = 2.0
    while True:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still readable {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_subscription(cf, dist_id: str) -> None:
    try:
        cf.delete_monitoring_subscription(DistributionId=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchMonitoringSubscription", "NoSuchDistribution"):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While additional metrics are Enabled, a create asking for Disabled is refused as a conflict and
    leaves them Enabled; once the subscription is deleted, the identical Disabled create succeeds.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateMonitoringSubscription.html
    """
    cf = ctx.client("cloudfront")
    created = cf.create_distribution_with_tags(
        DistributionConfigWithTags={
            "DistributionConfig": _distribution_config(ctx.unique_name("sim2real-monoff-")),
            "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
        }
    )
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _delete_distribution(cf, d))

    turned_on = cf.create_monitoring_subscription(DistributionId=dist_id, MonitoringSubscription=_subscription("Enabled"))
    ctx.on_cleanup(lambda d=dist_id: _drop_subscription(cf, d))
    assert _status_of(turned_on) == "Enabled", f"Enabled create answered status {_status_of(turned_on)!r}"
    stored = cf.get_monitoring_subscription(DistributionId=dist_id)
    assert _status_of(stored) == "Enabled", f"GetMonitoringSubscription read {_status_of(stored)!r}, expected 'Enabled'"

    refused = _refusal(
        lambda: cf.create_monitoring_subscription(DistributionId=dist_id, MonitoringSubscription=_subscription("Disabled"))
    )
    assert refused == ("MonitoringSubscriptionAlreadyExists", _EXISTS), (
        f"a Disabled create over the Enabled subscription answered {refused!r}"
    )
    kept = cf.get_monitoring_subscription(DistributionId=dist_id)
    assert _status_of(kept) == "Enabled", f"the refused Disabled create left the status {_status_of(kept)!r}"

    cf.delete_monitoring_subscription(DistributionId=dist_id)
    removed = _refusal(lambda: cf.get_monitoring_subscription(DistributionId=dist_id))
    assert removed == ("NoSuchMonitoringSubscription", _NO_SUBSCRIPTION), (
        f"GetMonitoringSubscription after the delete answered {removed!r}"
    )

    retried = cf.create_monitoring_subscription(DistributionId=dist_id, MonitoringSubscription=_subscription("Disabled"))
    assert _status_of(retried) == "Disabled", (
        f"the Disabled create with no subscription in place answered {_status_of(retried)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
