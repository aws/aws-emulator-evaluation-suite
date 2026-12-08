"""update-device-moves-site-and-clears-emptied-fields."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-moves-site-and-clears-emptied-fields"
GROUP = "update"
SERVICES = ["networkmanager"]

_GONE = "ResourceNotFoundException"
_ADDRESS = {"Address": "123 Any Street", "Latitude": "12.345", "Longitude": "-67.890"}


def _budget(ctx, floor: float = 60.0, cap: float = 300.0) -> float:
    """Seconds one wait may take: what the runner has left, kept between a floor and a cap."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _until(ctx, read, done, what: str):
    """Re-read until ``done(value)``; raises naming ``what`` and the last value on timeout."""
    limit = _budget(ctx)
    deadline = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {limit:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _absent(read) -> bool:
    """True once ``read()`` lists nothing or the resource answers not-found."""
    try:
        return read() == []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise


def _remove(ctx, delete, read, what: str):
    """A cleanup that deletes, waits until the resource is gone, and raises on any other error."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
        _until(ctx, lambda: _absent(read), bool, f"{what} deleted")

    return undo


def _label(desc: str) -> list:
    return [{"Key": "sim2real", "Value": desc}]


def _devices(nm, gn_id: str, **filters) -> list:
    pages = nm.get_paginator("get_devices").paginate(GlobalNetworkId=gn_id, **filters)
    return [d for page in pages for d in page["Devices"]]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDevice moves a device to another site, replaces the members it names, clears one set
    to an empty string and keeps the members it omits; GetDevices by id and by site agree.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_UpdateDevice.html
    """
    nm = ctx.client("networkmanager")

    gn_desc = ctx.unique_name("sim2real-nm-dev-gn-")
    gn = nm.create_global_network(Description=gn_desc, Tags=_label(gn_desc))["GlobalNetwork"]
    gn_id = gn["GlobalNetworkId"]
    ctx.on_cleanup(_remove(
        ctx,
        lambda: nm.delete_global_network(GlobalNetworkId=gn_id),
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        "global network",
    ))
    assert re.fullmatch(r"global-network-[0-9a-f]+", gn_id), f"GlobalNetworkId shape: {gn_id!r}"
    _until(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network AVAILABLE",
    )

    site_ids = []
    for leg in ("first", "second"):
        desc = ctx.unique_name(f"sim2real-nm-dev-{leg}-")
        site_id = nm.create_site(GlobalNetworkId=gn_id, Description=desc, Tags=_label(desc))["Site"]["SiteId"]
        ctx.on_cleanup(_remove(
            ctx,
            lambda sid=site_id: nm.delete_site(GlobalNetworkId=gn_id, SiteId=sid),
            lambda sid=site_id: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[sid])["Sites"],
            f"{leg} site",
        ))
        assert re.fullmatch(r"site-[0-9a-f]+", site_id), f"{leg} SiteId shape: {site_id!r}"
        _until(
            ctx,
            lambda sid=site_id: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[sid])["Sites"][0]["State"],
            lambda s: s == "AVAILABLE",
            f"{leg} site AVAILABLE",
        )
        site_ids.append(site_id)
    origin, destination = site_ids

    dev_desc = ctx.unique_name("sim2real-nm-dev-")
    created = nm.create_device(
        GlobalNetworkId=gn_id,
        SiteId=origin,
        Description=dev_desc,
        Type="router",
        Vendor="AnyCompany",
        Model="edge-100",
        SerialNumber="SN-0001",
        Location=_ADDRESS,
        Tags=_label(dev_desc),
    )["Device"]
    device_id = created["DeviceId"]
    ctx.on_cleanup(_remove(
        ctx,
        lambda: nm.delete_device(GlobalNetworkId=gn_id, DeviceId=device_id),
        lambda: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"],
        "device",
    ))
    assert re.fullmatch(r"device-[0-9a-f]+", device_id), f"DeviceId shape: {device_id!r}"
    arn_form = rf"arn:aws[a-z-]*:networkmanager::{ctx.account}:device/{gn_id}/{device_id}"
    assert re.fullmatch(arn_form, created["DeviceArn"]), f"DeviceArn shape: {created['DeviceArn']!r}"
    _until(
        ctx,
        lambda: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"][0]["State"],
        lambda s: s == "AVAILABLE",
        "device AVAILABLE",
    )

    updated = nm.update_device(
        GlobalNetworkId=gn_id,
        DeviceId=device_id,
        SiteId=destination,
        Vendor="Example Corp",
        Model="edge-200",
        Description="",
    )["Device"]
    echoed = {k: updated.get(k) for k in ("DeviceId", "DeviceArn", "GlobalNetworkId", "SiteId")}
    assert echoed == {
        "DeviceId": device_id,
        "DeviceArn": created["DeviceArn"],
        "GlobalNetworkId": gn_id,
        "SiteId": destination,
    }, f"UpdateDevice identity and site members: {echoed!r}"
    changed = {k: updated.get(k) for k in ("Vendor", "Model", "Type", "SerialNumber")}
    assert changed == {
        "Vendor": "Example Corp", "Model": "edge-200", "Type": "router", "SerialNumber": "SN-0001",
    }, f"UpdateDevice named members replaced and omitted ones kept, got {changed!r}"
    assert updated.get("Description", "") == "", (
        f"Description set to an empty string still reads {updated.get('Description')!r}"
    )
    assert updated.get("Location") == _ADDRESS, f"omitted Location changed to {updated.get('Location')!r}"

    stored = _until(
        ctx,
        lambda: nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"][0],
        lambda d: d["State"] == "AVAILABLE" and d.get("SiteId") == destination,
        "device AVAILABLE in the second site",
    )
    read_back = {k: stored.get(k) for k in ("SiteId", "Vendor", "Model", "Type", "SerialNumber", "Location")}
    assert read_back == {
        "SiteId": destination,
        "Vendor": "Example Corp",
        "Model": "edge-200",
        "Type": "router",
        "SerialNumber": "SN-0001",
        "Location": _ADDRESS,
    }, f"GetDevices after the update read {read_back!r}"
    assert stored.get("Description", "") == "", f"GetDevices Description is {stored.get('Description')!r}"
    assert stored["CreatedAt"] == created["CreatedAt"], (
        f"CreatedAt moved from {created['CreatedAt']!r} to {stored['CreatedAt']!r} on update"
    )

    in_destination = _until(
        ctx,
        lambda: [d["DeviceId"] for d in _devices(nm, gn_id, SiteId=destination)],
        lambda ids: device_id in ids,
        "device listed under the second site",
    )
    assert in_destination.count(device_id) == 1, f"device listed {in_destination.count(device_id)} times"
    in_origin = _until(
        ctx,
        lambda: [d["DeviceId"] for d in _devices(nm, gn_id, SiteId=origin)],
        lambda ids: device_id not in ids,
        "device no longer listed under the first site",
    )
    assert device_id not in in_origin, f"the first site still lists the device: {len(in_origin)} device(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
