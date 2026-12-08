"""update-network-replaces-ip-pools-and-keeps-omitted-settings."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-network-replaces-ip-pools-and-keeps-omitted-settings"
GROUP = "networks"
SERVICES = ["medialive"]


def _delete_network(ml, network_id, budget_s):
    """Delete the network and poll DescribeNetwork until it reads DELETED; not found is gone."""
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
            raise AssertionError(f"network {network_id} still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _settled(ml, network_id, budget_s):
    """DescribeNetwork once the network has left CREATING and UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        net = ml.describe_network(NetworkId=network_id)
        if net["State"] not in ("CREATING", "UPDATING"):
            return net
        if time.monotonic() > deadline:
            raise AssertionError(f"network {network_id} still {net['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _cidrs(items):
    return sorted(p["Cidr"] for p in items)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateNetwork with only IpPools replaces the whole pool list and leaves the name and
    routes it omitted as they were; DescribeNetwork and ListNetworks both show the result.
    """
    ml = ctx.client("medialive")
    name = ctx.unique_name("sim2real-behav-mlnet-")
    route = {"Cidr": "198.51.100.0/24", "Gateway": "192.0.2.1"}
    budget = max(30.0, min(120.0, ctx.time_left() / 4))

    created = ml.create_network(
        Name=name, IpPools=[{"Cidr": "192.0.2.0/28"}], Routes=[route], Tags={"sim2real": name}
    )
    network_id = created["Id"]
    ctx.on_cleanup(lambda nid=network_id: _delete_network(ml, nid, budget))
    assert network_id.isdigit(), f"CreateNetwork returned id {network_id!r}, expected digits"
    assert created["Arn"].endswith(f":network:{network_id}"), f"network ARN {created['Arn']!r}"

    new_pools = [{"Cidr": "192.0.2.64/28"}, {"Cidr": "192.0.2.128/28"}]
    updated = ml.update_network(NetworkId=network_id, IpPools=new_pools)
    assert _cidrs(updated["IpPools"]) == _cidrs(new_pools), (
        f"UpdateNetwork answered pools {updated['IpPools']!r}, sent {new_pools!r}"
    )

    net = _settled(ml, network_id, budget)
    got = (net["Name"], _cidrs(net["IpPools"]), net["Routes"], net["State"])
    want = (name, _cidrs(new_pools), [route], "IDLE")
    assert got == want, f"network reads (name, pools, routes, state) {got!r}, expected {want!r}"

    listed = [
        n for page in ml.get_paginator("list_networks").paginate() for n in page["Networks"]
        if n["Id"] == network_id
    ]
    assert len(listed) == 1, f"ListNetworks carries network {network_id} {len(listed)} times"
    entry = listed[0]
    assert (entry["Name"], _cidrs(entry["IpPools"]), entry["Routes"]) == got[:3], (
        f"ListNetworks entry {entry!r} disagrees with DescribeNetwork {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
