"""account-wide-send-metric-counts-sends-without-an-event-destination."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-wide-send-metric-counts-sends-without-an-event-destination"
GROUP = "metrics-delivery"
SERVICES = ["cloudwatch", "sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_METRIC_WAIT_S = 420.0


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


def _verified_domain(ctx, route53, sesv2) -> str:
    """Apex of the public zone carrying the DNS baseline tag, checked verified for sending."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG not in found["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            state = sesv2.get_email_identity(EmailIdentity=apex)
            assert state["VerifiedForSendingStatus"] is True, (
                f"the baseline domain is not verified for sending in {ctx.region}: "
                f"VerifiedForSendingStatus={state['VerifiedForSendingStatus']!r}"
            )
            return apex
    raise AssertionError("no public hosted zone carries the DNS baseline tag in this account")


def _cap(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 20.0))


def _send_sums(cw, config_set: str, since: datetime) -> tuple:
    """(account-wide Send, Send under this configuration set) since ``since``; None for no data."""
    def query(qid, dimensions):
        return {
            "Id": qid,
            "MetricStat": {
                "Metric": {"Namespace": "AWS/SES", "MetricName": "Send", "Dimensions": dimensions},
                "Period": 60,
                "Stat": "Sum",
            },
        }

    answer = cw.get_metric_data(
        MetricDataQueries=[
            query("account", []),
            query("own", [{"Name": "ses:configuration-set", "Value": config_set}]),
        ],
        StartTime=since,
        EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
    )
    by_id = {r["Id"]: r["Values"] for r in answer["MetricDataResults"]}
    return tuple(sum(by_id[k]) if by_id[k] else None for k in ("account", "own"))


def _await_sums(ctx, cw, config_set: str, since: datetime, done) -> tuple:
    """Poll the two Send sums until ``done(account, own)`` holds or the bounded wait ends."""
    deadline = time.monotonic() + _cap(ctx, _METRIC_WAIT_S)
    pause = 2.0
    account, own = _send_sums(cw, config_set, since)
    while not done(account, own) and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        account, own = _send_sums(cw, config_set, since)
    return account, own


@tags(
    "axis:happy-path",
    "cap:unclassified",
    "concern:data-plane",
    "concern:metrics",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """The dimensionless AWS/SES Send metric counts every send in the account: it rises for a
    message sent with no configuration set, then again for one counted through a destination.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-retrieving-cloudwatch.html
    """
    sesv2 = ctx.client("sesv2")
    cw = ctx.client("cloudwatch")
    route53 = ctx.client("route53")
    domain = _verified_domain(ctx, route53, sesv2)

    run_id = ctx.unique_name("sim2real-xsvc-")
    config_set = ctx.unique_name("sim2real-xsvc-cwacct-")
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName="sim2real-cw-acct",
        EventDestination={
            "Enabled": True,
            "MatchingEventTypes": ["SEND"],
            "CloudWatchDestination": {"DimensionConfigurations": [{
                "DimensionName": "ses:configuration-set",
                "DimensionValueSource": "MESSAGE_TAG",
                "DefaultDimensionValue": config_set,
            }]},
        },
    )

    now = datetime.now(timezone.utc)
    since = now.replace(second=0, microsecond=0) - timedelta(minutes=1)
    baseline, _ = _send_sums(cw, config_set, since)
    baseline = baseline or 0.0
    content = {"Simple": {
        "Subject": {"Data": "account metric probe"},
        "Body": {"Text": {"Data": "account metric probe"}},
    }}

    plain = sesv2.send_email(
        FromEmailAddress=f"{run_id}@{domain}",
        Destination={"ToAddresses": ["success@simulator.amazonses.com"]},
        Content=content,
    )
    message_id = plain.get("MessageId")
    assert isinstance(message_id, str) and message_id, f"the send answered {plain!r}"
    account, own = _await_sums(ctx, cw, config_set, since, lambda a, o: (a or 0.0) - baseline >= 1)
    assert own is None, (
        f"Send under ses:configuration-set={config_set!r} summed {own!r} before any message "
        "was sent with that configuration set"
    )
    assert account is not None and account - baseline >= 1, (
        f"the account-wide Send rose from {baseline!r} to {account!r} after a message sent "
        "with no configuration set, not by at least one"
    )

    routed = sesv2.send_email(
        FromEmailAddress=f"{run_id}@{domain}",
        Destination={"ToAddresses": ["success@simulator.amazonses.com"]},
        Content=content,
        ConfigurationSetName=config_set,
    )
    message_id = routed.get("MessageId")
    assert isinstance(message_id, str) and message_id, f"the send answered {routed!r}"
    account, own = _await_sums(
        ctx, cw, config_set, since, lambda a, o: o is not None and (a or 0.0) - baseline >= 2
    )
    assert own == 1, f"Send under ses:configuration-set={config_set!r} summed {own!r}, not 1"
    assert account is not None and account - baseline >= 2, (
        f"the account-wide Send rose from {baseline!r} to {account!r} over this check's two "
        "sends (one with no configuration set, one through the destination), not by at least two"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
