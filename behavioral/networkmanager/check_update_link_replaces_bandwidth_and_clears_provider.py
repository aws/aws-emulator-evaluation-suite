"""update-link-replaces-bandwidth-and-clears-provider."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-link-replaces-bandwidth-and-clears-provider"
GROUP = "update"
SERVICES = ["networkmanager"]

_MISSING = "ResourceNotFoundException"


def _window(ctx, floor: float = 60.0, cap: float = 300.0) -> float:
    """How long a single wait may run, taken from the time the runner still allows."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _poll(ctx, read, ok, goal: str):
    """Read until ``ok`` holds for the value; a timeout raises with the last value seen."""
    span = _window(ctx)
    stop = time.monotonic() + span
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"waited {span:.0f}s for {goal}; last value {seen!r}")
        time.sleep(2.0)


def _vanished(read) -> bool:
    try:
        return read() == []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _MISSING:
            return True
        raise


def _drop(ctx, delete, read, goal: str):
    """Teardown: delete, then wait for the read to come back empty; other errors propagate."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise
        _poll(ctx, lambda: _vanished(read), bool, goal)

    return go


def _link_ids(nm, gn_id: str, **filters) -> list:
    pages = nm.get_paginator("get_links").paginate(GlobalNetworkId=gn_id, **filters)
    return [link["LinkId"] for page in pages for link in page["Links"]]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateLink replaces the bandwidth, clears a provider sent as an empty string and keeps the
    type and site it omits; GetLinks filtered by provider and by type follow the change.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_UpdateLink.html
    """
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-nm-link-")
    marks = [{"Key": "sim2real", "Value": label}]

    gn_id = nm.create_global_network(Description=label, Tags=marks)["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_drop(
        ctx,
        lambda: nm.delete_global_network(GlobalNetworkId=gn_id),
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        "global network gone",
    ))
    assert re.fullmatch(r"global-network-[0-9a-f]+", gn_id), f"GlobalNetworkId is {gn_id!r}"
    _poll(
        ctx,
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
        "global network AVAILABLE",
    )

    site_id = nm.create_site(GlobalNetworkId=gn_id, Description=label, Tags=marks)["Site"]["SiteId"]
    ctx.on_cleanup(_drop(
        ctx,
        lambda: nm.delete_site(GlobalNetworkId=gn_id, SiteId=site_id),
        lambda: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[site_id])["Sites"],
        "site gone",
    ))
    assert re.fullmatch(r"site-[0-9a-f]+", site_id), f"SiteId is {site_id!r}"
    _poll(
        ctx,
        lambda: nm.get_sites(GlobalNetworkId=gn_id, SiteIds=[site_id])["Sites"][0]["State"],
        lambda s: s == "AVAILABLE",
        "site AVAILABLE",
    )

    provider = "AnyCompany"
    link_type = "broadband"
    made = nm.create_link(
        GlobalNetworkId=gn_id,
        SiteId=site_id,
        Description=label,
        Type=link_type,
        Provider=provider,
        Bandwidth={"UploadSpeed": 10, "DownloadSpeed": 20},
        Tags=marks,
    )["Link"]
    link_id = made["LinkId"]
    ctx.on_cleanup(_drop(
        ctx,
        lambda: nm.delete_link(GlobalNetworkId=gn_id, LinkId=link_id),
        lambda: nm.get_links(GlobalNetworkId=gn_id, LinkIds=[link_id])["Links"],
        "link gone",
    ))
    assert re.fullmatch(r"link-[0-9a-f]+", link_id), f"LinkId is {link_id!r}"
    arn_form = rf"arn:aws[a-z-]*:networkmanager::{ctx.account}:link/{gn_id}/{link_id}"
    assert re.fullmatch(arn_form, made["LinkArn"]), f"LinkArn is {made['LinkArn']!r}"
    _poll(
        ctx,
        lambda: nm.get_links(GlobalNetworkId=gn_id, LinkIds=[link_id])["Links"][0]["State"],
        lambda s: s == "AVAILABLE",
        "link AVAILABLE",
    )
    by_provider = _poll(
        ctx, lambda: _link_ids(nm, gn_id, Provider=provider), lambda ids: link_id in ids,
        "link listed under its provider",
    )
    assert link_id in by_provider, f"provider filter before the update missed the link: {by_provider!r}"

    new_bandwidth = {"UploadSpeed": 50, "DownloadSpeed": 100}
    answer = nm.update_link(
        GlobalNetworkId=gn_id, LinkId=link_id, Bandwidth=new_bandwidth, Provider="",
    )["Link"]
    ident = {k: answer.get(k) for k in ("LinkId", "LinkArn", "GlobalNetworkId", "SiteId")}
    assert ident == {
        "LinkId": link_id, "LinkArn": made["LinkArn"], "GlobalNetworkId": gn_id, "SiteId": site_id,
    }, f"UpdateLink identity members: {ident!r}"
    assert answer.get("Bandwidth") == new_bandwidth, f"UpdateLink Bandwidth: {answer.get('Bandwidth')!r}"
    assert answer.get("Type") == link_type, f"omitted Type became {answer.get('Type')!r}"
    assert answer.get("Description") == label, f"omitted Description became {answer.get('Description')!r}"
    assert answer.get("Provider", "") == "", f"Provider sent empty still reads {answer.get('Provider')!r}"

    stored = _poll(
        ctx,
        lambda: nm.get_links(GlobalNetworkId=gn_id, LinkIds=[link_id])["Links"][0],
        lambda link: link["State"] == "AVAILABLE" and link.get("Bandwidth") == new_bandwidth,
        "link AVAILABLE with the new bandwidth",
    )
    kept = {k: stored.get(k) for k in ("SiteId", "Type", "Description", "Bandwidth")}
    assert kept == {
        "SiteId": site_id, "Type": link_type, "Description": label, "Bandwidth": new_bandwidth,
    }, f"GetLinks after the update: {kept!r}"
    assert stored.get("Provider", "") == "", f"GetLinks Provider is {stored.get('Provider')!r}"

    after_provider = _poll(
        ctx, lambda: _link_ids(nm, gn_id, Provider=provider), lambda ids: link_id not in ids,
        "link dropped from its old provider filter",
    )
    assert link_id not in after_provider, f"old provider filter still lists the link: {after_provider!r}"
    by_type = _poll(
        ctx, lambda: _link_ids(nm, gn_id, Type=link_type), lambda ids: link_id in ids,
        "link listed under its kept type",
    )
    assert by_type == [link_id], f"type filter lists {by_type!r}, expected only the one link"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
