"""update-device-to-site-of-other-global-network-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-to-site-of-other-global-network-rejected"
GROUP = "update"
SERVICES = ["networkmanager"]

_ABSENT = "ResourceNotFoundException"


def _limit(ctx, floor: float = 60.0, cap: float = 300.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _settle(ctx, look, good, aim: str):
    """Look again until ``good``; raises naming ``aim`` and the last look after the limit."""
    limit = _limit(ctx)
    cutoff = time.monotonic() + limit
    while True:
        seen = look()
        if good(seen):
            return seen
        if time.monotonic() > cutoff:
            raise AssertionError(f"{aim} still not true after {limit:.0f}s; last look {seen!r}")
        time.sleep(2.0)


def _refused(call):
    """The ``(code, message)`` a refused call carries; success raises with what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _empty(look) -> bool:
    try:
        return look() == []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _ABSENT:
            return True
        raise


def _cleanup(ctx, delete, look, aim: str):
    """Delete, then wait for ``look`` to come back empty; any other error is raised."""

    def act() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _ABSENT:
                raise
        _settle(ctx, lambda: _empty(look), bool, aim)

    return act


def _network(ctx, nm, tag: str) -> str:
    gn_id = nm.create_global_network(
        Description=tag, Tags=[{"Key": "sim2real", "Value": tag}]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_cleanup(
        ctx,
        lambda: nm.delete_global_network(GlobalNetworkId=gn_id),
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        "global network deleted",
    ))
    assert re.fullmatch(r"global-network-[0-9a-f]+", gn_id), f"GlobalNetworkId looks like {gn_id!r}"
    _settle(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network AVAILABLE",
    )
    return gn_id


def _new_site(ctx, nm, gn_id: str, tag: str) -> str:
    site_id = nm.create_site(
        GlobalNetworkId=gn_id, Description=tag, Tags=[{"Key": "sim2real", "Value": tag}]
    )["Site"]["SiteId"]
    ctx.on_cleanup(_cleanup(
        ctx,
        lambda: nm.delete_site(GlobalNetworkId=gn_id, SiteId=site_id),
        lambda: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[site_id])["Sites"],
        "site deleted",
    ))
    assert re.fullmatch(r"site-[0-9a-f]+", site_id), f"SiteId looks like {site_id!r}"
    _settle(
        ctx,
        lambda: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[site_id])["Sites"][0]["State"],
        lambda s: s == "AVAILABLE",
        "site AVAILABLE",
    )
    return site_id


def _device_site(nm, gn_id: str, device_id: str):
    devices = nm.get_devices(GlobalNetworkId=gn_id, DeviceIds=[device_id])["Devices"]
    assert len(devices) == 1, f"GetDevices by id returned {len(devices)} devices"
    return devices[0]["State"], devices[0].get("SiteId")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDevice refuses a SiteId that belongs to another global network and leaves the
    device in its site, while a site of the device's own global network is accepted.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_UpdateDevice.html
    """
    nm = ctx.client("networkmanager")
    home_tag = ctx.unique_name("sim2real-nm-home-")
    away_tag = ctx.unique_name("sim2real-nm-away-")

    home = _network(ctx, nm, home_tag)
    away = _network(ctx, nm, away_tag)
    current = _new_site(ctx, nm, home, home_tag)
    sibling = _new_site(ctx, nm, home, home_tag)
    foreign = _new_site(ctx, nm, away, away_tag)

    device_id = nm.create_device(
        GlobalNetworkId=home, SiteId=current, Description=home_tag, Type="router",
        Tags=[{"Key": "sim2real", "Value": home_tag}],
    )["Device"]["DeviceId"]
    ctx.on_cleanup(_cleanup(
        ctx,
        lambda: nm.delete_device(GlobalNetworkId=home, DeviceId=device_id),
        lambda: nm.get_devices(GlobalNetworkId=home, DeviceIds=[device_id])["Devices"],
        "device deleted",
    ))
    assert re.fullmatch(r"device-[0-9a-f]+", device_id), f"DeviceId looks like {device_id!r}"
    _settle(ctx, lambda: _device_site(nm, home, device_id), lambda v: v == ("AVAILABLE", current),
            "device AVAILABLE in its first site")

    code, message = _refused(
        lambda: nm.update_device(GlobalNetworkId=home, DeviceId=device_id, SiteId=foreign)
    )
    assert (code, message) == ("ValidationException", "Site not found."), f"moving to another network's site answered {(code, message)!r}"

    state, site_now = _device_site(nm, home, device_id)
    assert site_now == current, "the refused update moved the device to a different site"
    assert state == "AVAILABLE", f"the refused update left the device {state!r}"

    moved = nm.update_device(GlobalNetworkId=home, DeviceId=device_id, SiteId=sibling)["Device"]
    assert moved["SiteId"] == sibling, "UpdateDevice to a site of the same network did not take the site"
    final = _settle(ctx, lambda: _device_site(nm, home, device_id), lambda v: v == ("AVAILABLE", sibling),
                    "device AVAILABLE in the sibling site")
    assert final == ("AVAILABLE", sibling), f"device after the accepted update reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
