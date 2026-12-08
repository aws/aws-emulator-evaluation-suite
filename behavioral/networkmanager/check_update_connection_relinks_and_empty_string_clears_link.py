"""update-connection-relinks-and-empty-string-clears-link."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-connection-relinks-and-empty-string-clears-link"
GROUP = "connections"
SERVICES = ["networkmanager"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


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


def _wait(ctx, read, done, what: str):
    """Read until ``done(value)`` holds; raise naming the last value when time runs out."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _gone_after(ctx, delete, read, what: str):
    """Delete, then wait until ``read()`` returns an empty list."""

    def run() -> None:
        delete()
        _wait(ctx, read, lambda items: not items, f"{what} disappears after its delete")

    return run


def _one(items: list, what: str) -> dict:
    assert len(items) == 1, f"expected exactly one {what}, got {items!r}"
    return items[0]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConnection replaces only the links it names: a new LinkId keeps the connected
    link and description, and an empty string removes the connected link from the connection.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_UpdateConnection.html
    Reference: https://docs.aws.amazon.com/network-manager/latest/tgwnm/updating-a-connection.html
    """
    nm = ctx.client("networkmanager")
    account = ctx.client("sts").get_caller_identity()["Account"]
    nf = "ResourceNotFoundException"

    gn = nm.create_global_network(Description=ctx.unique_name("sim2real-conn-relink-"), Tags=_TAG)
    gn_id = gn["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), nf))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    site_id = nm.create_site(GlobalNetworkId=gn_id, Description="relink site", Tags=_TAG)[
        "Site"
    ]["SiteId"]
    ctx.on_cleanup(_teardown(_gone_after(
        ctx,
        lambda: nm.delete_site(GlobalNetworkId=gn_id, SiteId=site_id),
        lambda: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[site_id])["Sites"],
        "site",
    ), nf))
    assert re.fullmatch(r"site-[0-9a-f]{8,17}", site_id), f"site id {site_id!r}"

    devices = []
    for label in ("near", "far"):
        dev_id = nm.create_device(
            GlobalNetworkId=gn_id, SiteId=site_id, Description=f"{label} router", Tags=_TAG
        )["Device"]["DeviceId"]
        ctx.on_cleanup(_teardown(_gone_after(
            ctx,
            lambda d=dev_id: nm.delete_device(GlobalNetworkId=gn_id, DeviceId=d),
            lambda d=dev_id: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[d])["Devices"],
            "device",
        ), nf))
        assert re.fullmatch(r"device-[0-9a-f]{8,17}", dev_id), f"device id {dev_id!r}"
        devices.append(dev_id)
    near, far = devices

    links = {}
    for label, owner in (("first", near), ("second", near), ("remote", far)):
        link_id = nm.create_link(
            GlobalNetworkId=gn_id, SiteId=site_id, Description=f"{label} circuit",
            Bandwidth={"UploadSpeed": 10, "DownloadSpeed": 10}, Tags=_TAG,
        )["Link"]["LinkId"]
        ctx.on_cleanup(_teardown(_gone_after(
            ctx,
            lambda k=link_id: nm.delete_link(GlobalNetworkId=gn_id, LinkId=k),
            lambda k=link_id: nm.get_links(GlobalNetworkId=gn_id, LinkIds=[k])["Links"],
            "link",
        ), nf))
        assert re.fullmatch(r"link-[0-9a-f]{8,17}", link_id), f"link id {link_id!r}"
        _wait(ctx, lambda k=link_id: _one(
            nm.get_links(GlobalNetworkId=gn_id, LinkIds=[k])["Links"], "link")["State"],
            lambda s: s == "AVAILABLE", f"link {label} AVAILABLE")
        nm.associate_link(GlobalNetworkId=gn_id, DeviceId=owner, LinkId=link_id)
        ctx.on_cleanup(_teardown(_gone_after(
            ctx,
            lambda o=owner, k=link_id: nm.disassociate_link(
                GlobalNetworkId=gn_id, DeviceId=o, LinkId=k),
            lambda o=owner, k=link_id: nm.get_link_associations(
                GlobalNetworkId=gn_id, DeviceId=o, LinkId=k)["LinkAssociations"],
            "link association",
        ), nf))
        _wait(ctx, lambda o=owner, k=link_id: _one(nm.get_link_associations(
            GlobalNetworkId=gn_id, DeviceId=o, LinkId=k)["LinkAssociations"],
            "link association")["LinkAssociationState"],
            lambda s: s == "AVAILABLE", f"link {label} associated")
        links[label] = link_id

    created = nm.create_connection(
        GlobalNetworkId=gn_id, DeviceId=near, ConnectedDeviceId=far,
        LinkId=links["first"], ConnectedLinkId=links["remote"],
        Description="primary path", Tags=_TAG,
    )["Connection"]
    conn_id = created["ConnectionId"]
    ctx.on_cleanup(_teardown(_gone_after(
        ctx,
        lambda: nm.delete_connection(GlobalNetworkId=gn_id, ConnectionId=conn_id),
        lambda: nm.get_connections(GlobalNetworkId=gn_id, ConnectionIds=[conn_id])["Connections"],
        "connection",
    ), nf))
    assert re.fullmatch(r"connection-[0-9a-f]{8,17}", conn_id), f"connection id {conn_id!r}"

    def read_conn() -> dict:
        return _one(
            nm.get_connections(GlobalNetworkId=gn_id, ConnectionIds=[conn_id])["Connections"],
            "connection",
        )

    _wait(ctx, read_conn, lambda c: c["State"] == "AVAILABLE", "connection AVAILABLE")

    relinked = nm.update_connection(
        GlobalNetworkId=gn_id, ConnectionId=conn_id, LinkId=links["second"]
    )["Connection"]
    assert relinked["ConnectionId"] == conn_id, f"update answered for {relinked!r}"
    assert relinked["LinkId"] == links["second"], f"update echoed LinkId {relinked.get('LinkId')!r}"

    after = _wait(ctx, read_conn,
                  lambda c: c["State"] == "AVAILABLE" and c.get("LinkId") == links["second"],
                  "connection reads the new LinkId")
    expected_arn = f"arn:aws:networkmanager::{account}:connection/{gn_id}/{conn_id}"
    assert after["ConnectionArn"] == expected_arn, f"ConnectionArn {after['ConnectionArn']!r}"
    assert (after["DeviceId"], after["ConnectedDeviceId"]) == (near, far), (
        f"devices changed to {(after['DeviceId'], after['ConnectedDeviceId'])!r}"
    )
    assert after.get("ConnectedLinkId") == links["remote"], (
        f"an update naming only LinkId changed ConnectedLinkId to {after.get('ConnectedLinkId')!r}"
    )
    assert after.get("Description") == "primary path", (
        f"an update naming only LinkId changed Description to {after.get('Description')!r}"
    )

    nm.update_connection(GlobalNetworkId=gn_id, ConnectionId=conn_id, ConnectedLinkId="")
    cleared = _wait(ctx, read_conn,
                    lambda c: c["State"] == "AVAILABLE" and c.get("ConnectedLinkId") != links["remote"],
                    "connection drops its connected link")
    assert "ConnectedLinkId" not in cleared, (
        f"an empty ConnectedLinkId left {cleared.get('ConnectedLinkId')!r} on the connection"
    )
    assert cleared.get("LinkId") == links["second"], f"LinkId became {cleared.get('LinkId')!r}"
    assert cleared.get("Description") == "primary path", (
        f"Description became {cleared.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
