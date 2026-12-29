"""event-configuration-listing-holds-gateway-with-topic-set-until-deleted."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-configuration-listing-holds-gateway-with-topic-set-until-deleted"
GROUP = "event-configuration"
SERVICES = ["iotwireless"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gateway_entries(iw) -> dict:
    """Every WirelessGateway entry of ListEventConfigurations, keyed by identifier."""
    entries, token = {}, None
    while True:
        kwargs = {"ResourceType": "WirelessGateway", "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = iw.list_event_configurations(**kwargs)
        for item in page.get("EventConfigurationsList", []):
            entries[item["Identifier"]] = item
        token = page.get("NextToken")
        if not token:
            return entries


def _poll_entries(ctx, iw, done, what: str) -> dict:
    """Re-read the listing until ``done(entries)`` holds; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    while True:
        entries = _gateway_entries(iw)
        if done(entries):
            return entries
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; listing held {len(entries)} gateways")
        time.sleep(2)


_ID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gateway(ctx, iw, label: str) -> str:
    """Create a tagged US915 gateway, register its delete, and return its id once its UUID form holds."""
    resp = iw.create_wireless_gateway(
        Name=ctx.unique_name(f"sim2real-behav-iotw-evcfg-{label}-"),
        Description="sim2real event configuration listing",
        LoRaWAN={"GatewayEui": secrets.token_hex(8), "RfRegion": "US915"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    gateway_id = resp["Id"]
    ctx.on_cleanup(_teardown(lambda g=gateway_id: iw.delete_wireless_gateway(Id=g),
                             "ResourceNotFoundException"))
    assert isinstance(gateway_id, str) and _ID_FORM.fullmatch(gateway_id), (
        f"the {label} gateway id is not a UUID: {gateway_id!r}"
    )
    return gateway_id


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListEventConfigurations lists a gateway once its connection status topic is set, with the
    value set, leaves an untouched twin gateway out, and drops the gateway once it is deleted.
    """
    iw = ctx.client("iotwireless")

    watched = _gateway(ctx, iw, "watched")
    untouched = _gateway(ctx, iw, "untouched")

    assert watched != untouched, "both gateways were given the same id"

    iw.update_resource_event_configuration(
        Identifier=watched,
        IdentifierType="WirelessGatewayId",
        ConnectionStatus={"WirelessGatewayIdEventTopic": "Enabled"},
    )
    own = iw.get_resource_event_configuration(Identifier=watched, IdentifierType="WirelessGatewayId")
    topic = own["ConnectionStatus"]["WirelessGatewayIdEventTopic"]
    assert topic == "Enabled", f"the gateway's own configuration read back {topic!r}, not 'Enabled'"

    entries = _poll_entries(ctx, iw, lambda e: watched in e, "the configured gateway to be listed")
    item = entries[watched]
    assert item["IdentifierType"] == "WirelessGatewayId", (
        f"the listed entry has identifier type {item['IdentifierType']!r}, not 'WirelessGatewayId'"
    )
    listed = item["Events"]["ConnectionStatus"]["WirelessGatewayIdEventTopic"]
    assert listed == "Enabled", f"the listing reports the connection status topic as {listed!r}"
    assert untouched not in entries, (
        f"a gateway whose event configuration was never set is listed: {entries[untouched]!r}"
    )

    iw.delete_wireless_gateway(Id=watched)
    entries = _poll_entries(ctx, iw, lambda e: watched not in e, "the deleted gateway to leave the listing")
    try:
        gone = iw.get_resource_event_configuration(Identifier=watched, IdentifierType="WirelessGatewayId")
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"the deleted gateway's event configuration still reads: {gone!r}")
    assert got == ("ResourceNotFoundException", f"Wireless Gateway with id {watched} doesn't exist"), (
        f"reading the deleted gateway's event configuration gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
