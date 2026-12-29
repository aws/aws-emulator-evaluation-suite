"""multicast-group-naming-deleted-gateway-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-group-naming-deleted-gateway-rejected"
GROUP = "multicast"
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


_ID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _assert_id(value, what: str) -> None:
    """Assert ``value`` has the lower-case UUID form IoT Wireless gives the ids it mints."""
    assert isinstance(value, str) and _ID_FORM.fullmatch(value), f"{what} id is not a UUID: {value!r}"


def _group_ids_named(iw, name: str) -> list:
    """Ids of every multicast group in the account carrying ``name``."""
    found, token = [], None
    while True:
        page = iw.list_multicast_groups(**({"NextToken": token} if token else {}))
        found += [g["Id"] for g in page.get("MulticastGroupList", []) if g.get("Name") == name]
        token = page.get("NextToken")
        if not token:
            return found


def _wait_gateway_gone(ctx, iw, gateway_id: str) -> None:
    """Read the gateway until it is not found, so the refusal below cannot meet a lagging delete."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(90.0, left - 60.0))
    while True:
        try:
            iw.get_wireless_gateway(Identifier=gateway_id, IdentifierType="WirelessGatewayId")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted gateway still reads back")
        time.sleep(2)


def _lorawan(gateway_id: str) -> dict:
    return {
        "RfRegion": "US915",
        "DlClass": "ClassC",
        "ParticipatingGateways": {"GatewayList": [gateway_id], "TransmissionInterval": 500},
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A multicast group's participating gateway list must name gateways that exist: the list
    naming a live gateway is accepted, and once that gateway is deleted the same list is refused.
    """
    iw = ctx.client("iotwireless")
    gateway = iw.create_wireless_gateway(
        Name=ctx.unique_name("sim2real-behav-iotw-mcdel-gw-"),
        Description="sim2real multicast relay",
        LoRaWAN={"GatewayEui": secrets.token_hex(8), "RfRegion": "US915"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(_teardown(lambda g=gateway: iw.delete_wireless_gateway(Id=g),
                             "ResourceNotFoundException"))
    _assert_id(gateway, "the gateway")

    control = iw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-mcdel-live-"),
        LoRaWAN=_lorawan(gateway),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(_teardown(lambda g=control: iw.delete_multicast_group(Id=g),
                             "ResourceNotFoundException"))
    _assert_id(control, "the live-gateway multicast group")
    stored = iw.get_multicast_group(Id=control)["LoRaWAN"]["ParticipatingGateways"]["GatewayList"]
    assert stored == [gateway], f"the live-gateway group stored gateway list {stored!r}"
    iw.delete_multicast_group(Id=control)

    iw.delete_wireless_gateway(Id=gateway)
    _wait_gateway_gone(ctx, iw, gateway)
    refused_name = ctx.unique_name("sim2real-behav-iotw-mcdel-dead-")
    # Should AWS accept the list anyway, every group under this name is removed.
    ctx.on_cleanup(lambda n=refused_name: [iw.delete_multicast_group(Id=g)
                                           for g in _group_ids_named(iw, n)])
    try:
        made = iw.create_multicast_group(
            Name=refused_name, LoRaWAN=_lorawan(gateway), Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"a gateway list naming a deleted gateway was accepted: {made!r}")
    expected = (
        "ResourceNotFoundException",
        f"CreateMulticastGroup-{ctx.account} wireless gateway doesn't exist, wireless gateway ID = {gateway}",
    )
    assert got == expected, f"naming the deleted gateway gave {got!r}, expected {expected!r}"
    leaked = _group_ids_named(iw, refused_name)
    assert leaked == [], f"the refused request still created multicast groups {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
