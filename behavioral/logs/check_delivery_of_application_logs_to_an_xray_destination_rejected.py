"""delivery-of-application-logs-to-an-xray-destination-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delivery-of-application-logs-to-an-xray-destination-rejected"
GROUP = "vended-delivery"
SERVICES = ["logs"]

_DELIVERY_ID = re.compile(r"^[0-9A-Za-z]{1,64}$")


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _deliveries_from(logs, source: str) -> list:
    found = []
    for page in logs.get_paginator("describe_deliveries").paginate():
        found.extend(d for d in page["deliveries"] if d["deliverySourceName"] == source)
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDelivery pairing an APPLICATION_LOGS source with an X-Ray destination is refused and
    creates no delivery, because X-Ray takes only trace log types; the same source reaches a log group.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateDelivery.html
    """
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-xsvc-xrd-")
    runtime = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/sim2real_{uuid.uuid4().hex[:10]}-BBBBBBBBBB"

    group = f"{stem}-group"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    source = f"{stem}-app"
    put = logs.put_delivery_source(name=source, resourceArn=runtime, logType="APPLICATION_LOGS",
                                   tags={"sim2real": CHECK})["deliverySource"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_source(name=source),
                             "ResourceNotFoundException"))
    assert (put["service"], put["logType"]) == ("bedrock-agentcore", "APPLICATION_LOGS"), (
        f"delivery source {put!r}")

    xray = logs.put_delivery_destination(name=f"{stem}-xray", deliveryDestinationType="XRAY",
                                         tags={"sim2real": CHECK})["deliveryDestination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=f"{stem}-xray"),
                             "ResourceNotFoundException"))
    assert xray["deliveryDestinationType"] == "XRAY", f"X-Ray destination {xray!r}"
    destinations = f"arn:aws:logs:{ctx.region}:{ctx.account}:delivery-destination:"
    assert xray["arn"] == f"{destinations}{stem}-xray", (
        f"X-Ray destination ARN reads {xray['arn'].replace(ctx.account, '<account>')!r}")

    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    cwl = logs.put_delivery_destination(
        name=f"{stem}-cwl",
        deliveryDestinationConfiguration={"destinationResourceArn": group_arn},
        tags={"sim2real": CHECK})["deliveryDestination"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=f"{stem}-cwl"),
                             "ResourceNotFoundException"))
    assert cwl["deliveryDestinationType"] == "CWL", f"log group destination {cwl!r}"
    assert cwl["arn"] == f"{destinations}{stem}-cwl", (
        f"log group destination ARN reads {cwl['arn'].replace(ctx.account, '<account>')!r}")

    got = _refusal(lambda: logs.create_delivery(
        deliverySourceName=source, deliveryDestinationArn=xray["arn"], tags={"sim2real": CHECK}))
    assert got == ("ValidationException",
                   "Invalid destination type provided for this resource and log type."), (
        f"APPLICATION_LOGS to an X-Ray destination answered {got!r}")
    stray = _deliveries_from(logs, source)
    assert stray == [], f"the refused pairing left deliveries behind: {stray!r}"

    made = logs.create_delivery(deliverySourceName=source, deliveryDestinationArn=cwl["arn"],
                                tags={"sim2real": CHECK})["delivery"]
    ctx.on_cleanup(_teardown(lambda i=made["id"]: logs.delete_delivery(id=i),
                             "ResourceNotFoundException"))
    assert _DELIVERY_ID.fullmatch(made["id"]), f"delivery id {made['id']!r} is not 1-64 alphanumerics"
    read = logs.get_delivery(id=made["id"])["delivery"]
    assert (read["deliverySourceName"], read["deliveryDestinationArn"],
            read["deliveryDestinationType"]) == (source, cwl["arn"], "CWL"), (
        f"the log group delivery reads back as {read!r}")
    listed = [d["id"] for d in _deliveries_from(logs, source)]
    assert listed == [made["id"]], f"deliveries from the source: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
