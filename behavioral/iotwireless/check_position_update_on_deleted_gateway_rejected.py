"""position-update-on-deleted-gateway-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'position-update-on-deleted-gateway-rejected'
GROUP = 'gateway-position'
SERVICES = ['iotwireless']

_GW = "WirelessGateway"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _point(lon: float, lat: float, alt: float) -> bytes:
    return json.dumps({"type": "Point", "coordinates": [lon, lat, alt],
                       "properties": {"timestamp": "2021-06-07T08:09:10Z"}}).encode()


def _read(iw, gw_id: str) -> dict:
    body = iw.get_resource_position(ResourceIdentifier=gw_id, ResourceType=_GW)["GeoJsonPayload"]
    return json.loads(body.read())


def _gateway(ctx, iw, label: str) -> str:
    gw = iw.create_wireless_gateway(
        Name=ctx.unique_name(f"sim2real-behav-iotw-{label}-"),
        LoRaWAN={"GatewayEui": secrets.token_hex(8), "RfRegion": "US915"},
        Tags=[{"Key": "sim2real", "Value": "position-after-delete"}],
    )
    gw_id = gw["Id"]
    ctx.on_cleanup(_teardown(lambda i=gw_id: iw.delete_wireless_gateway(Id=i),
                             "ResourceNotFoundException"))
    assert _UUID.match(gw_id), f"the created gateway id is not a UUID ({len(gw_id)} chars)"
    arn_tail = f":iotwireless:{ctx.region}:{ctx.account}:WirelessGateway/{gw_id}"
    assert gw["Arn"].endswith(arn_tail) and gw["Arn"].startswith("arn:"), (
        "the created gateway ARN does not name its Region, account and id"
    )
    return gw_id


def _until_gone(ctx, iw, gw_id: str) -> None:
    """Poll the gateway until a read reports it not found."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        try:
            iw.get_wireless_gateway(Identifier=gw_id, IdentifierType="WirelessGatewayId")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("deleted gateway still readable when the wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a gateway is deleted its position can be neither written nor read, while a sibling
    gateway keeps the position written to it.
    """
    iw = ctx.client("iotwireless")
    doomed = _gateway(ctx, iw, "pos-del")
    sibling = _gateway(ctx, iw, "pos-keep")

    iw.update_resource_position(ResourceIdentifier=doomed, ResourceType=_GW,
                                GeoJsonPayload=_point(1.25, 2.5, 3.0))
    iw.update_resource_position(ResourceIdentifier=sibling, ResourceType=_GW,
                                GeoJsonPayload=_point(-4.75, 5.5, 6.0))
    before = _read(iw, doomed)
    assert before["coordinates"] == [1.25, 2.5, 3], (
        f"the position written to the gateway reads back as {before.get('coordinates')!r}"
    )

    iw.delete_wireless_gateway(Id=doomed)
    _until_gone(ctx, iw, doomed)

    code, msg = _error(lambda: iw.update_resource_position(
        ResourceIdentifier=doomed, ResourceType=_GW, GeoJsonPayload=_point(7.0, 8.0, 9.0)))
    assert (code, msg) == ("ResourceNotFoundException", "Resource not found."), (
        f"a position write to the deleted gateway was refused with {code!r}: {msg!r}"
    )
    code, msg = _error(lambda: _read(iw, doomed))
    assert (code, msg) == ("ResourceNotFoundException", "Resource not found."), (
        f"a position read of the deleted gateway was refused with {code!r}: {msg!r}"
    )

    kept = _read(iw, sibling)
    assert kept["coordinates"] == [-4.75, 5.5, 6], (
        f"the sibling gateway's position reads {kept.get('coordinates')!r}, expected [-4.75, 5.5, 6]"
    )
    iw.update_resource_position(ResourceIdentifier=sibling, ResourceType=_GW,
                                GeoJsonPayload=_point(7.0, 8.0, 9.0))
    moved = _read(iw, sibling)
    assert moved["coordinates"] == [7, 8, 9], (
        f"the write refused on the deleted gateway, sent to a live one, reads {moved.get('coordinates')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
