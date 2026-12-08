"""get-wireless-gateway-resolves-one-gateway-by-id-eui-and-thing-name."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-wireless-gateway-resolves-one-gateway-by-id-eui-and-thing-name"
GROUP = "wireless-gateway-lookup"
SERVICES = ["iotwireless"]

# GetWirelessGateway answers a gateway it cannot resolve with one of these texts.
_MISSING_GATEWAY = ("Wireless Gateway is not found", "Wireless Gateway doesn't exist")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _outcome(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, or an empty code and the result it returned."""
    try:
        return "", repr(fn())
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _until(ctx, read, done, what: str):
    """Re-read until ``done(result)`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left or 120.0) - 30.0))
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {result!r}")
        time.sleep(2)


def _get(iw, identifier: str, kind: str) -> dict:
    return iw.get_wireless_gateway(Identifier=identifier, IdentifierType=kind)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetWirelessGateway answers the same gateway by its id, by its GatewayEui and, once a thing is
    associated, by that thing's name, and stops resolving the thing name after disassociation.
    """
    iw = ctx.client("iotwireless")
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-gwlookup-")
    eui = uuid.uuid4().hex[:16]

    made = iw.create_wireless_gateway(
        Name=name,
        Description="gateway resolved through every identifier type",
        LoRaWAN={"GatewayEui": eui, "RfRegion": "US915"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        ClientRequestToken=str(uuid.uuid4()),
    )
    gw_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda g=gw_id: iw.delete_wireless_gateway(Id=g),
                             "ResourceNotFoundException"))
    assert _UUID.match(gw_id), f"CreateWirelessGateway Id is not a UUID: {gw_id!r}"
    arn_shape = rf"^arn:aws[a-z-]*:iotwireless:{ctx.region}:{ctx.account}:WirelessGateway/{gw_id}$"
    assert re.match(arn_shape, made["Arn"]), (
        f"CreateWirelessGateway Arn has shape {made['Arn'].split(':')[2:3]!r}, expected {arn_shape!r}"
    )

    by_id = _get(iw, gw_id, "WirelessGatewayId")
    assert (by_id["Id"], by_id["Arn"], by_id["Name"]) == (gw_id, made["Arn"], name), (
        f"read by id returned Id/Arn/Name {by_id.get('Id')!r}/{by_id.get('Arn')!r}/{by_id.get('Name')!r}"
    )
    lorawan = by_id["LoRaWAN"]
    assert (lorawan["GatewayEui"], lorawan["RfRegion"]) == (eui, "US915"), (
        f"read by id returned LoRaWAN {lorawan!r}, expected GatewayEui {eui!r} and RfRegion US915"
    )
    assert by_id.get("ThingName") is None and by_id.get("ThingArn") is None, (
        f"a gateway with no thing reported ThingName {by_id.get('ThingName')!r}"
    )

    by_eui = _until(ctx, lambda: _get(iw, eui, "GatewayEui"),
                    lambda r: r.get("Id") == gw_id, "read by GatewayEui resolving the gateway")
    assert (by_eui["Arn"], by_eui["Name"], by_eui["LoRaWAN"]["GatewayEui"]) == (made["Arn"], name, eui), (
        f"read by GatewayEui returned Name {by_eui.get('Name')!r}, LoRaWAN {by_eui.get('LoRaWAN')!r}"
    )

    thing = ctx.unique_name("sim2real-gwthing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t),
                             "ResourceNotFoundException"))
    iw.associate_wireless_gateway_with_thing(Id=gw_id, ThingArn=thing_arn)
    ctx.on_cleanup(_teardown(
        lambda g=gw_id: iw.disassociate_wireless_gateway_from_thing(Id=g),
        "ResourceNotFoundException"))

    by_thing = _until(ctx, lambda: _get(iw, thing, "ThingName"),
                      lambda r: r.get("Id") == gw_id, "read by ThingName resolving the gateway")
    assert (by_thing["ThingName"], by_thing["ThingArn"]) == (thing, thing_arn), (
        f"read by ThingName returned ThingName {by_thing.get('ThingName')!r}, "
        f"ThingArn matches: {by_thing.get('ThingArn') == thing_arn}"
    )
    linked = _get(iw, gw_id, "WirelessGatewayId")
    assert (linked.get("ThingName"), linked.get("ThingArn")) == (thing, thing_arn), (
        f"read by id after association returned ThingName {linked.get('ThingName')!r}"
    )

    iw.disassociate_wireless_gateway_from_thing(Id=gw_id)
    unlinked = _until(ctx, lambda: _get(iw, gw_id, "WirelessGatewayId"),
                      lambda r: r.get("ThingName") is None, "ThingName cleared after disassociation")
    assert unlinked.get("ThingArn") is None, (
        f"ThingArn still reported after disassociation: {unlinked.get('ThingArn') is not None}"
    )
    code, message = _until(ctx, lambda: _outcome(lambda: _get(iw, thing, "ThingName")),
                           lambda r: r[0] != "", "read by the disassociated thing name refusing")
    assert code == "ResourceNotFoundException" and message in _MISSING_GATEWAY, (
        f"read by a disassociated thing name gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
