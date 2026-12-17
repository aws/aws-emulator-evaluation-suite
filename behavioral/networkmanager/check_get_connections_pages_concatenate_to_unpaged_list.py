"""get-connections-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-connections-pages-concatenate-to-unpaged-list"
GROUP = "connections"
SERVICES = ["networkmanager"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float = 300.0):
    """Re-read ``read()`` every 2 s until ``done`` accepts it; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(2)


def _walk(nm, gn_id: str, page_size: int, **filters) -> list[list[str]]:
    """Every page of GetConnections at ``page_size``, as the connection ids each page carried."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = dict(GlobalNetworkId=gn_id, MaxResults=page_size, **filters)
        if token:
            kwargs["NextToken"] = token
        resp = nm.get_connections(**kwargs)
        pages.append([c["ConnectionId"] for c in resp["Connections"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) <= 20, f"paging at size {page_size} did not end after 20 pages: {pages!r}"


def _drop_device(ctx, nm, gn_id: str, device_id: str) -> None:
    nm.delete_device(GlobalNetworkId=gn_id, DeviceId=device_id)
    _wait_for(ctx, lambda: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"],
              lambda found: not found, f"device {device_id} deletion", cap_s=120.0)


def _drop_connection(ctx, nm, gn_id: str, conn_id: str) -> None:
    nm.delete_connection(GlobalNetworkId=gn_id, ConnectionId=conn_id)
    _wait_for(ctx, lambda: nm.get_connections(GlobalNetworkId=gn_id,
                                              ConnectionIds=[conn_id])["Connections"],
              lambda found: not found, f"connection {conn_id} deletion", cap_s=120.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetConnections paged one connection at a time yields pages that together hold the same
    connections as the unpaged list, with no connection repeated, for the global network and per device.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_GetConnections.html
    """
    nm = ctx.client("networkmanager")

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-conn-pages-"), Tags=[_TAG]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), _NOT_FOUND))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    _wait_for(ctx, lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
              lambda s: s == "AVAILABLE", "global network AVAILABLE")

    devices = []
    for label in ("hub", "east", "west"):
        dev = nm.create_device(GlobalNetworkId=gn_id, Description=f"{label} router", Tags=[_TAG])
        dev_id = dev["Device"]["DeviceId"]
        ctx.on_cleanup(_teardown(lambda d=dev_id: _drop_device(ctx, nm, gn_id, d), _NOT_FOUND))
        assert re.fullmatch(r"device-[0-9a-f]{8,17}", dev_id), f"device id {dev_id!r}"
        devices.append(dev_id)
    hub, east, west = devices

    wanted = {}
    for a, b in ((hub, east), (hub, west), (east, west)):
        made = nm.create_connection(GlobalNetworkId=gn_id, DeviceId=a, ConnectedDeviceId=b, Tags=[_TAG])
        conn_id = made["Connection"]["ConnectionId"]
        ctx.on_cleanup(_teardown(lambda c=conn_id: _drop_connection(ctx, nm, gn_id, c), _NOT_FOUND))
        assert re.fullmatch(r"connection-[0-9a-f]{8,17}", conn_id), f"connection id {conn_id!r}"
        wanted[conn_id] = (a, b)

    unpaged = _wait_for(
        ctx,
        lambda: nm.get_connections(GlobalNetworkId=gn_id, MaxResults=500),
        lambda r: {c["ConnectionId"] for c in r["Connections"]} == set(wanted),
        "the unpaged list naming all three connections",
    )
    assert not unpaged.get("NextToken"), "a 500-item page over 3 connections carried a NextToken"
    unpaged_ids = [c["ConnectionId"] for c in unpaged["Connections"]]
    assert len(set(unpaged_ids)) == len(unpaged_ids), (
        f"the unpaged list repeated a connection: {unpaged_ids!r}"
    )

    pages = _walk(nm, gn_id, 1)
    assert all(len(p) <= 1 for p in pages), f"a MaxResults=1 page held more than one item: {pages!r}"
    flat = [cid for p in pages for cid in p]
    assert len(flat) == len(set(flat)), f"paging at size 1 returned a connection twice: {pages!r}"
    assert set(flat) == set(unpaged_ids), (
        f"pages at size 1 gave {sorted(flat)!r}, the unpaged list {sorted(unpaged_ids)!r}"
    )

    pairs = _walk(nm, gn_id, 2)
    flat2 = [cid for p in pairs for cid in p]
    assert all(len(p) <= 2 for p in pairs), f"a MaxResults=2 page held more than two items: {pairs!r}"
    assert sorted(flat2) == sorted(unpaged_ids), (
        f"pages at size 2 gave {sorted(flat2)!r}, the unpaged list {sorted(unpaged_ids)!r}"
    )

    by_hub = [cid for p in _walk(nm, gn_id, 1, DeviceId=hub) for cid in p]
    hub_expected = {cid for cid, (a, b) in wanted.items() if hub in (a, b)}
    assert len(by_hub) == len(set(by_hub)), f"paging the hub's connections repeated one: {by_hub!r}"
    assert set(by_hub) == hub_expected, (
        f"the hub's paged connections were {sorted(by_hub)!r}, expected {sorted(hub_expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
