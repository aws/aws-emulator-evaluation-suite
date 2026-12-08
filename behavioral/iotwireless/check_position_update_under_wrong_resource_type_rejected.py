"""position-update-under-wrong-resource-type-rejected."""
from __future__ import annotations

import json
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "position-update-under-wrong-resource-type-rejected"
GROUP = "resource-position"
SERVICES = ["iotwireless"]

_HOME = {"type": "Point", "coordinates": [-122.3321, 47.6062, 56.0]}
_MOVED = {"type": "Point", "coordinates": [2.3522, 48.8566, 35.5]}


def _refusal(fn) -> tuple[str, str, dict]:
    """(code, message, body) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", ""), exc.response
    raise AssertionError(f"the update was accepted, but it names the wrong resource type: {out!r}")


def _position(iotw, gw_id: str) -> dict:
    """The gateway's stored position as a parsed document, or {} when none is set."""
    raw = iotw.get_resource_position(ResourceIdentifier=gw_id, ResourceType="WirelessGateway")
    data = raw["GeoJsonPayload"].read()
    return json.loads(data) if data else {}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A gateway's position written under ResourceType WirelessDevice is refused as not found and the
    stored position stays as it was; the identical write under WirelessGateway then replaces it.
    """
    iotw = ctx.client("iotwireless")
    created = iotw.create_wireless_gateway(
        Name=ctx.unique_name("sim2real-behav-iotw-posgw-"),
        LoRaWAN={"GatewayEui": secrets.token_hex(8), "RfRegion": "US915"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    gw_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda: iotw.delete_wireless_gateway(Id=gw_id), "ResourceNotFoundException")
    )
    assert len(gw_id) == 36 and gw_id.count("-") == 4, f"gateway id is not a UUID: {gw_id!r}"

    iotw.update_resource_position(
        ResourceIdentifier=gw_id, ResourceType="WirelessGateway",
        GeoJsonPayload=json.dumps(_HOME).encode(),
    )
    before = _position(iotw, gw_id)
    assert before.get("coordinates") == _HOME["coordinates"], (
        f"the control write did not store its coordinates: {before!r}"
    )

    code, message, resp = _refusal(
        lambda: iotw.update_resource_position(
            ResourceIdentifier=gw_id, ResourceType="WirelessDevice",
            GeoJsonPayload=json.dumps(_MOVED).encode(),
        )
    )
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert (code, status) == ("ResourceNotFoundException", 404), (
        f"expected ResourceNotFoundException (404), got {code!r} ({status}): {message!r}"
    )
    assert message == "Resource not found.", f"unexpected message {message!r}"
    assert resp.get("ResourceType") == "WirelessDevice", (
        f"the refusal names resource type {resp.get('ResourceType')!r}, not WirelessDevice"
    )

    after_refusal = _position(iotw, gw_id)
    assert after_refusal.get("coordinates") == _HOME["coordinates"], (
        f"the refused write changed the gateway's position: {after_refusal!r}"
    )

    iotw.update_resource_position(
        ResourceIdentifier=gw_id, ResourceType="WirelessGateway",
        GeoJsonPayload=json.dumps(_MOVED).encode(),
    )
    moved = _position(iotw, gw_id)
    assert moved.get("coordinates") == _MOVED["coordinates"], (
        f"the same write under WirelessGateway did not replace the position: {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
