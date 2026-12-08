"""list-networks-pages-one-at-a-time-to-every-own-network."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-networks-pages-one-at-a-time-to-every-own-network"
GROUP = "networks"
SERVICES = ["medialive"]


def _remove(ml, network_id, budget_s):
    """DeleteNetwork, then poll DescribeNetwork until DELETED; NotFoundException means gone."""
    try:
        ml.delete_network(NetworkId=network_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        state = ml.describe_network(NetworkId=network_id)["State"]
        if state == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"network {network_id} reads {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _pages(ml, own):
    """ListNetworks pages at one network per page, NextToken followed by hand, until every id
    in ``own`` has been listed or the listing ends; a token handed back twice never ends."""
    pages, token, tokens = [], None, set()
    while True:
        kw = {"MaxResults": 1}
        if token:
            kw["NextToken"] = token
        page = ml.list_networks(**kw)
        pages.append(page.get("Networks", []))
        token = page.get("NextToken")
        listed = {n["Id"] for p in pages for n in p}
        if not token or own <= listed:
            return pages
        assert token not in tokens, f"ListNetworks repeated a NextToken after {len(pages)} pages"
        tokens.add(token)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListNetworks at MaxResults=1 returns at most one network a page and, followed by
    NextToken, reaches each of two new networks once, with the name, pools and routes
    DescribeNetwork reports.
    """
    ml = ctx.client("medialive")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    specs = [
        ("192.0.2.16/28", {"Cidr": "198.51.100.0/25", "Gateway": "192.0.2.17"}),
        ("192.0.2.32/28", {"Cidr": "198.51.100.128/25", "Gateway": "192.0.2.33"}),
    ]
    own = {}
    for cidr, route in specs:
        name = ctx.unique_name("sim2real-behav-mlnet-")
        nid = ml.create_network(
            Name=name, IpPools=[{"Cidr": cidr}], Routes=[route], Tags={"sim2real": name}
        )["Id"]
        ctx.on_cleanup(lambda n=nid: _remove(ml, n, budget))
        assert nid.isdigit(), f"CreateNetwork returned id {nid!r}, expected digits"
        own[nid] = (name, [{"Cidr": cidr}], [route])

    for nid, want in own.items():
        net = ml.describe_network(NetworkId=nid)
        got = (net["Name"], net["IpPools"], net["Routes"])
        assert got == want, f"DescribeNetwork {nid} reads {got!r}, created {want!r}"

    pages = _pages(ml, set(own))
    oversized = [len(p) for p in pages if len(p) > 1]
    assert oversized == [], f"pages at MaxResults=1 held {oversized!r} networks"
    seen = [n for p in pages for n in p if n["Id"] in own]
    ids = sorted(n["Id"] for n in seen)
    assert ids == sorted(own), f"paged ListNetworks reached own networks {ids!r}, want {sorted(own)!r}"
    for n in seen:
        got = (n["Name"], n["IpPools"], n["Routes"])
        assert got == own[n["Id"]], f"listed network {n['Id']} reads {got!r}, created {own[n['Id']]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
