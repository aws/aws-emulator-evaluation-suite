"""update-site-through-other-global-network-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-site-through-other-global-network-rejected"
GROUP = "update"
SERVICES = ["networkmanager"]

_UNKNOWN = "ResourceNotFoundException"


def _room(ctx, floor: float = 60.0, cap: float = 300.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _hold_until(ctx, probe, fine, what: str):
    """Probe until ``fine``; a timeout raises with the last probe and ``what`` it waited for."""
    room = _room(ctx)
    finish = time.monotonic() + room
    while True:
        got = probe()
        if fine(got):
            return got
        if time.monotonic() > finish:
            raise AssertionError(f"gave up on {what} after {room:.0f}s; last probe {got!r}")
        time.sleep(2.0)


def _rejection(call):
    """``(code, message)`` of the call's refusal; an accepted call raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused; it answered {reply!r}")


def _none_left(probe) -> bool:
    try:
        return probe() == []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _UNKNOWN:
            return True
        raise


def _teardown(ctx, delete, probe, what: str):
    def act() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _UNKNOWN:
                raise
        _hold_until(ctx, lambda: _none_left(probe), bool, what)

    return act


def _global_network(ctx, nm, text: str) -> str:
    gn_id = nm.create_global_network(
        Description=text, Tags=[{"Key": "sim2real", "Value": text}]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(
        ctx,
        lambda: nm.delete_global_network(GlobalNetworkId=gn_id),
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        "global network removal",
    ))
    assert re.fullmatch(r"global-network-[0-9a-f]+", gn_id), f"GlobalNetworkId is shaped {gn_id!r}"
    _hold_until(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network AVAILABLE",
    )
    return gn_id


def _description(nm, gn_id: str, site_id: str):
    sites = nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[site_id])["Sites"]
    assert len(sites) == 1, f"GetSites by id returned {len(sites)} sites"
    return sites[0]["State"], sites[0].get("Description")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSite names the site through its own global network: sent through another global
    network it is refused and the site is unchanged; through its own network it is applied.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_UpdateSite.html
    """
    nm = ctx.client("networkmanager")
    owner_text = ctx.unique_name("sim2real-nm-owner-")
    other_text = ctx.unique_name("sim2real-nm-other-")

    owner = _global_network(ctx, nm, owner_text)
    other = _global_network(ctx, nm, other_text)

    site_id = nm.create_site(
        GlobalNetworkId=owner, Description=owner_text, Tags=[{"Key": "sim2real", "Value": owner_text}]
    )["Site"]["SiteId"]
    ctx.on_cleanup(_teardown(
        ctx,
        lambda: nm.delete_site(GlobalNetworkId=owner, SiteId=site_id),
        lambda: nm.get_sites(GlobalNetworkId=owner, SiteIds=[site_id])["Sites"],
        "site removal",
    ))
    assert re.fullmatch(r"site-[0-9a-f]+", site_id), f"SiteId is shaped {site_id!r}"
    _hold_until(ctx, lambda: _description(nm, owner, site_id), lambda v: v == ("AVAILABLE", owner_text),
                "site AVAILABLE")

    revised = f"{owner_text}-revised"
    code, message = _rejection(
        lambda: nm.update_site(GlobalNetworkId=other, SiteId=site_id, Description=revised)
    )
    assert (code, message) == ("ResourceNotFoundException", "Resource not found."), f"update through another network answered {(code, message)!r}"

    state, text = _description(nm, owner, site_id)
    assert text == owner_text, f"the refused update changed the description to {text!r}"
    assert state == "AVAILABLE", f"the refused update left the site {state!r}"

    applied = nm.update_site(GlobalNetworkId=owner, SiteId=site_id, Description=revised)["Site"]
    assert applied["Description"] == revised, f"the accepted update answered {applied['Description']!r}"
    final = _hold_until(ctx, lambda: _description(nm, owner, site_id), lambda v: v == ("AVAILABLE", revised),
                        "site AVAILABLE with the revised description")
    assert final == ("AVAILABLE", revised), f"site after the accepted update reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
