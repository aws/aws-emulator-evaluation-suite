"""event-destination-default-dimension-value-outside-charset-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-destination-default-dimension-value-outside-charset-rejected"
GROUP = "metrics-delivery"
SERVICES = ["cloudwatch", "sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_DIMENSION = "probe-run"
_DESTINATION = "sim2real-cw-default"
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


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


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


def _send_total(cw, dimension_value: str, since: datetime):
    """Sum of AWS/SES Send under the one probe dimension since ``since``; None with no datapoint."""
    answer = cw.get_metric_data(
        MetricDataQueries=[{
            "Id": "sends",
            "MetricStat": {
                "Metric": {
                    "Namespace": "AWS/SES",
                    "MetricName": "Send",
                    "Dimensions": [{"Name": _DIMENSION, "Value": dimension_value}],
                },
                "Period": 60,
                "Stat": "Sum",
            },
        }],
        StartTime=since,
        EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
    )
    values = answer["MetricDataResults"][0]["Values"]
    return sum(values) if values else None


def _destination_default(sesv2, config_set: str) -> str:
    listed = sesv2.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    mine = [d for d in listed["EventDestinations"] if d["Name"] == _DESTINATION]
    assert len(mine) == 1, f"expected one destination named {_DESTINATION!r}, got {listed!r}"
    dims = mine[0]["CloudWatchDestination"]["DimensionConfigurations"]
    assert [d["DimensionName"] for d in dims] == [_DIMENSION], f"dimensions read back {dims!r}"
    return dims[0]["DefaultDimensionValue"]


def _definition(default_value: str) -> dict:
    return {
        "Enabled": True,
        "MatchingEventTypes": ["SEND"],
        "CloudWatchDestination": {
            "DimensionConfigurations": [{
                "DimensionName": _DIMENSION,
                "DimensionValueSource": "MESSAGE_TAG",
                "DefaultDimensionValue": default_value,
            }]
        },
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:metrics",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A CloudWatch destination default value with a character outside letters, digits, _ - @ .
    is refused and leaves the old default; its legal neighbour is what an untagged send reports.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-cloudwatch.html
    """
    sesv2 = ctx.client("sesv2")
    cw = ctx.client("cloudwatch")
    route53 = ctx.client("route53")
    domain = _verified_domain(ctx, route53, sesv2)

    run_id = ctx.unique_name("sim2real-xsvc-")
    config_set = ctx.unique_name("sim2real-xsvc-cwdef-")
    first_default = f"{run_id}-first"
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=_DESTINATION,
        EventDestination=_definition(first_default),
    )
    created = _destination_default(sesv2, config_set)
    assert created == first_default, f"the created default reads back as {created!r}"

    refused_default = f"{run_id}!probe"
    code, message = _refusal(lambda: sesv2.update_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=_DESTINATION,
        EventDestination=_definition(refused_default),
    ))
    assert (code, message) == (
        "BadRequestException",
        f"Invalid default value <{refused_default}> for dimension <{_DIMENSION}>: only "
        'alphanumeric ASCII characters, "_", "@", ".", and "-" are allowed.',
    ), (
        f"refused default value answered {(code, message)!r}"
    )
    kept = _destination_default(sesv2, config_set)
    assert kept == first_default, f"after the refusal the default reads {kept!r}"

    # The legal neighbour keeps the characters the refused value broke and adds @ and .
    legal_default = f"{run_id}@probe.example"
    sesv2.update_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=_DESTINATION,
        EventDestination=_definition(legal_default),
    )
    stored = _destination_default(sesv2, config_set)
    assert stored == legal_default, f"the accepted default reads back as {stored!r}"

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    sent = sesv2.send_email(
        FromEmailAddress=f"{run_id}@{domain}",
        Destination={"ToAddresses": ["success@simulator.amazonses.com"]},
        Content={"Simple": {
            "Subject": {"Data": "default dimension value probe"},
            "Body": {"Text": {"Data": "untagged message"}},
        }},
        ConfigurationSetName=config_set,
    )
    assert isinstance(sent.get("MessageId"), str) and sent["MessageId"], f"send answered {sent!r}"

    deadline = time.monotonic() + _cap(ctx, _METRIC_WAIT_S)
    pause = 2.0
    total = _send_total(cw, legal_default, since)
    while total is None and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        total = _send_total(cw, legal_default, since)
    assert total == 1, (
        f"Send under {_DIMENSION}={legal_default!r} summed {total!r}; "
        "expected the one untagged send"
    )
    stale = _send_total(cw, first_default, since)
    assert stale is None, f"Send under the replaced default {first_default!r} summed {stale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
