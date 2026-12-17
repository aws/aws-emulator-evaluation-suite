"""send-bulk-email-entry-tag-value-with-exclamation-mark-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-entry-tag-value-with-exclamation-mark-rejected"
GROUP = "metrics-delivery"
SERVICES = ["cloudwatch", "sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_TAG_NAME = "bulk-run"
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
    """Per value, the summed AWS/SES Send under the bulk-run dimension since ``since``, or None."""
    queries = [{
        "Id": f"q{i}",
        "MetricStat": {
            "Metric": {
                "Namespace": "AWS/SES",
                "MetricName": "Send",
                "Dimensions": [{"Name": _TAG_NAME, "Value": value}],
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
    return [sum(by_id[f"q{i}"]) if by_id[f"q{i}"] else None for i in range(len(values))]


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
    """SendBulkEmail fails an entry whose tag value holds an exclamation mark with
    INVALID_PARAMETER and sends nothing for it, while its neighbour with . and @ is counted.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-cloudwatch.html
    """
    sesv2 = ctx.client("sesv2")
    cw = ctx.client("cloudwatch")
    route53 = ctx.client("route53")
    domain = _verified_domain(ctx, route53, sesv2)

    run_id = ctx.unique_name("sim2real-xsvc-")
    config_set = ctx.unique_name("sim2real-xsvc-cwbulk-")
    template = ctx.unique_name("sim2real-xsvc-bulktpl-")
    unset_value = f"{run_id}-unset"

    sesv2.create_email_template(
        TemplateName=template,
        TemplateContent={"Subject": "bulk tag probe", "Text": "bulk tag probe for {{who}}"},
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_email_template(TemplateName=template), "NotFoundException"
    ))
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName="sim2real-cw-bulk",
        EventDestination={
            "Enabled": True,
            "MatchingEventTypes": ["SEND"],
            "CloudWatchDestination": {"DimensionConfigurations": [{
                "DimensionName": _TAG_NAME,
                "DimensionValueSource": "MESSAGE_TAG",
                "DefaultDimensionValue": unset_value,
            }]},
        },
    )

    def entry(tag_value: str) -> dict:
        return {
            "Destination": {"ToAddresses": ["success@simulator.amazonses.com"]},
            "ReplacementTags": [{"Name": _TAG_NAME, "Value": tag_value}],
            "ReplacementEmailContent": {
                "ReplacementTemplate": {"ReplacementTemplateData": '{"who": "entry"}'}
            },
        }

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    refused_value = f"{run_id}!probe"
    # The legal neighbour holds a period and an at sign, which a tag value may carry.
    legal_value = f"{run_id}.probe@bulk"
    answer = sesv2.send_bulk_email(
        FromEmailAddress=f"{run_id}@{domain}",
        DefaultContent={"Template": {"TemplateName": template, "TemplateData": '{"who": "x"}'}},
        BulkEmailEntries=[entry(refused_value), entry(legal_value)],
        ConfigurationSetName=config_set,
    )
    results = answer["BulkEmailEntryResults"]
    assert len(results) == 2, f"two entries answered {results!r}"
    refused, accepted = results
    expected_error = (
        f"Invalid tag value <{refused_value}>: only alphanumeric ASCII characters, "
        "'_',  '-' , '.', '@' are allowed."
    )
    assert (refused["Status"], refused.get("Error"), refused.get("MessageId")) == (
        "INVALID_PARAMETER", expected_error, None
    ), f"the entry tagged with an exclamation mark answered {refused!r}"
    assert accepted["Status"] == "SUCCESS", f"the legal entry answered {accepted!r}"
    message_id = accepted.get("MessageId")
    assert isinstance(message_id, str) and message_id, f"the legal entry answered {accepted!r}"

    deadline = time.monotonic() + _cap(ctx, _METRIC_WAIT_S)
    pause = 2.0
    values = [legal_value, refused_value, unset_value]
    totals = _send_totals(cw, values, since)
    while totals[0] is None and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        totals = _send_totals(cw, values, since)
    assert totals == [1, None, None], (
        f"Send by {_TAG_NAME} value (legal, refused, default) summed {totals!r}; "
        "expected only the accepted entry, once, under its own tag value"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
