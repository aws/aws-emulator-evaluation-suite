"""header-dimension-value-outside-documented-charset-is-published-verbatim."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "header-dimension-value-outside-documented-charset-is-published-verbatim"
GROUP = "metrics-delivery"
SERVICES = ["cloudwatch", "sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_HEADER = "X-Probe-Token"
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


def _send_totals(cw, values: list, since: datetime) -> list:
    """Per header value, the summed AWS/SES Send under the header dimension, or None."""
    queries = [{
        "Id": f"h{i}",
        "MetricStat": {
            "Metric": {
                "Namespace": "AWS/SES",
                "MetricName": "Send",
                "Dimensions": [{"Name": _HEADER, "Value": value}],
            },
            "Period": 60,
            "Stat": "Sum",
        },
    } for i, value in enumerate(values)]
    answer = cw.get_metric_data(
        MetricDataQueries=queries,
        StartTime=since,
        EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
    )
    by_id = {r["Id"]: r["Values"] for r in answer["MetricDataResults"]}
    return [sum(by_id[f"h{i}"]) if by_id[f"h{i}"] else None for i in range(len(values))]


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
    """A header dimension value holding a space or an exclamation mark is published verbatim as
    its own Send dimension value, as one of letters, digits, _ @ - and . is, never as the default.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-cloudwatch.html
    """
    sesv2 = ctx.client("sesv2")
    cw = ctx.client("cloudwatch")
    route53 = ctx.client("route53")
    domain = _verified_domain(ctx, route53, sesv2)

    run_id = ctx.unique_name("sim2real-xsvc-")
    config_set = ctx.unique_name("sim2real-xsvc-cwhdr-")
    default_value = f"{run_id}-absent"
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName="sim2real-cw-header",
        EventDestination={
            "Enabled": True,
            "MatchingEventTypes": ["SEND"],
            "CloudWatchDestination": {"DimensionConfigurations": [{
                "DimensionName": _HEADER,
                "DimensionValueSource": "EMAIL_HEADER",
                "DefaultDimensionValue": default_value,
            }]},
        },
    )

    def send(header_value: str) -> None:
        sent = sesv2.send_email(
            FromEmailAddress=f"{run_id}@{domain}",
            Destination={"ToAddresses": ["success@simulator.amazonses.com"]},
            Content={"Simple": {
                "Subject": {"Data": "header dimension probe"},
                "Body": {"Text": {"Data": "header dimension probe"}},
                "Headers": [{"Name": _HEADER, "Value": header_value}],
            }},
            ConfigurationSetName=config_set,
        )
        message_id = sent.get("MessageId")
        assert isinstance(message_id, str) and message_id, (
            f"the send with {_HEADER}={header_value!r} answered {sent!r}"
        )

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    header_values = [f"{run_id}.twin@probe", f"{run_id} spaced", f"{run_id}!bang"]
    for value in header_values:
        send(value)
        time.sleep(1.2)  # fixed-wait: the sandbox sends at most one message a second

    values = header_values + [default_value]
    deadline = time.monotonic() + _cap(ctx, _METRIC_WAIT_S)
    pause = 2.0
    totals = _send_totals(cw, values, since)
    while None in totals[:3] and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        totals = _send_totals(cw, values, since)
    assert totals == [1, 1, 1, None], (
        f"Send by {_HEADER} value (documented charset, space, exclamation mark, default) summed "
        f"{totals!r}; expected each message once under its own header value"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
