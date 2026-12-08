"""update-wireless-gateway-changes-only-supplied-members."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-wireless-gateway-changes-only-supplied-members"
GROUP = "wireless-gateway-update"
SERVICES = ["iotwireless"]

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


def _listed(iw, gw_id: str):
    """The ListWirelessGateways entry for ``gw_id``, or None, read across every page."""
    token = None
    for _ in range(100):
        page = iw.list_wireless_gateways(**({"NextToken": token} if token else {}))
        for entry in page["WirelessGatewayList"]:
            if entry.get("Id") == gw_id:
                return entry
        token = page.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListWirelessGateways kept returning a NextToken after 100 pages")


def _view(record: dict) -> tuple:
    lw = record.get("LoRaWAN") or {}
    return (
        record.get("Name"),
        record.get("Description"),
        lw.get("GatewayEui"),
        lw.get("RfRegion"),
        lw.get("JoinEuiFilters"),
        lw.get("NetIdFilters"),
        lw.get("MaxEirp"),
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateWirelessGateway changes exactly the members it is sent and keeps every other one,
    and GetWirelessGateway and the ListWirelessGateways entry both show the merged gateway.
    """
    iw = ctx.client("iotwireless")
    name = ctx.unique_name("sim2real-gwupdate-")
    eui = uuid.uuid4().hex[:16]
    join_range = [["0000000000000001", "00000000000000ff"]]

    made = iw.create_wireless_gateway(
        Name=name,
        Description="first description",
        LoRaWAN={
            "GatewayEui": eui,
            "RfRegion": "US915",
            "JoinEuiFilters": join_range,
            "NetIdFilters": ["000001"],
            "MaxEirp": 10.0,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        ClientRequestToken=str(uuid.uuid4()),
    )
    gw_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda g=gw_id: iw.delete_wireless_gateway(Id=g),
                             "ResourceNotFoundException"))
    assert _UUID.match(gw_id), f"CreateWirelessGateway Id is not a UUID: {gw_id!r}"
    arn_shape = rf"^arn:aws[a-z-]*:iotwireless:{ctx.region}:{ctx.account}:WirelessGateway/{gw_id}$"
    assert re.match(arn_shape, made["Arn"]), (
        f"CreateWirelessGateway Arn has service/region {made['Arn'].split(':')[2:4]!r}, expected {arn_shape!r}"
    )

    def read():
        return iw.get_wireless_gateway(Identifier=gw_id, IdentifierType="WirelessGatewayId")

    first = (name, "first description", eui, "US915", join_range, ["000001"], 10.0)
    created = _view(read())
    assert created == first, f"created gateway reads back as {created!r}, sent {first!r}"

    iw.update_wireless_gateway(Id=gw_id, Description="second description")
    second = (name, "second description", eui, "US915", join_range, ["000001"], 10.0)
    got = _until(ctx, read, lambda r: r.get("Description") == "second description",
                 "the description update")
    assert _view(got) == second, f"after a description-only update the gateway is {_view(got)!r}"

    renamed = f"{name}-b"
    iw.update_wireless_gateway(Id=gw_id, Name=renamed, NetIdFilters=["000002", "00001a"],
                               MaxEirp=20.0)
    third = (renamed, "second description", eui, "US915", join_range, ["000002", "00001a"], 20.0)
    got = _until(ctx, read, lambda r: r.get("Name") == renamed, "the rename")
    assert _view(got) == third, f"after updating Name, NetIdFilters and MaxEirp the gateway is {_view(got)!r}"
    assert got["Arn"] == made["Arn"] and got["Id"] == gw_id, (
        f"an update changed the gateway's identity: Id {got.get('Id')!r}"
    )

    entry = _until(ctx, lambda: _listed(iw, gw_id),
                   lambda e: e is not None and e.get("Name") == renamed,
                   "the list entry showing the update")
    assert _view(entry) == third, f"ListWirelessGateways shows {_view(entry)!r}, expected {third!r}"
    assert entry["Arn"] == made["Arn"], "the list entry's Arn differs from the one CreateWirelessGateway returned"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
