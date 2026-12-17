"""list-context-stores-network-filter-scopes-and-matches-get."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-context-stores-network-filter-scopes-and-matches-get"
GROUP = "context-store"
SERVICES = ["networkmanager"]

_MEMBERS = ("ContextStoreArn", "ContextStoreId", "CreatedAt", "Description", "GlobalNetworkId", "State")


def _until(read, done, *, budget_s: float = 300.0, step_s: float = 2.0):
    """Repeat ``read`` until ``done`` accepts its answer; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled answer within {budget_s}s; last answer {value!r}")
        time.sleep(step_s)


def _drop_network(nm, gn_id) -> None:
    """Delete the global network and wait until DescribeGlobalNetworks no longer returns it."""
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        lambda found: found == [], budget_s=600.0,
    )


def _state(nm, store_id):
    try:
        return nm.get_context_store(ContextStoreId=store_id)["ContextStore"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "DELETED"
        raise


def _retire(nm, store_id) -> None:
    """Delete a context store unless it is already DELETED, then wait for DELETED."""
    _until(lambda: _state(nm, store_id), lambda s: s in ("AVAILABLE", "DELETED"), budget_s=600.0)
    if _state(nm, store_id) == "AVAILABLE":
        nm.delete_context_store(ContextStoreId=store_id)
    _until(lambda: _state(nm, store_id), lambda s: s == "DELETED", budget_s=600.0)


def _listed(nm, **filters) -> dict:
    found = {}
    kwargs = dict(filters)
    while True:
        page = nm.list_context_stores(**kwargs)
        for store in page.get("ContextStores", []):
            found[store["ContextStoreId"]] = store
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _tag_map(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list}


def _network_with_store(ctx, nm, label: str, colour: str):
    network = nm.create_global_network(
        Description=f"{label}-{colour}", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["GlobalNetwork"]
    gn_id = network["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _drop_network(nm, g))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
    )
    store_id = nm.create_context_store(
        GlobalNetworkId=gn_id, Description=f"{label}-{colour}-store",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "colour", "Value": colour}],
        ClientToken=str(uuid.uuid4()),
    )["ContextStore"]["ContextStoreId"]
    ctx.on_cleanup(lambda s=store_id: _retire(nm, s))
    assert re.fullmatch(r"context-store-[0-9a-f]{8,17}", store_id), f"context store id {store_id!r}"
    return gn_id, store_id


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListContextStores filtered by GlobalNetworkId returns only that network's store, and its item
    carries the same ARN, id, creation time, description, network, state and tags as GetContextStore.
    """
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-cslist-")
    red_gn, red_store = _network_with_store(ctx, nm, label, "red")
    blue_gn, blue_store = _network_with_store(ctx, nm, label, "blue")
    assert red_gn != blue_gn, "the two created global networks share one id"
    assert red_store != blue_store, "the two created context stores share one id"

    for gn_id, store_id, colour, other in (
        (red_gn, red_store, "red", blue_store), (blue_gn, blue_store, "blue", red_store)
    ):
        got = _until(lambda s=store_id: nm.get_context_store(ContextStoreId=s)["ContextStore"],
                     lambda cs: cs["State"] == "AVAILABLE", budget_s=600.0)
        assert got["GlobalNetworkId"] == gn_id, f"{colour} store names network {got['GlobalNetworkId']!r}"
        assert got["Description"] == f"{label}-{colour}-store", f"{colour} description {got['Description']!r}"
        assert _tag_map(got["Tags"]) == {"sim2real": CHECK, "colour": colour}, f"{colour} tags {got['Tags']!r}"

        scoped = _until(lambda g=gn_id: _listed(nm, GlobalNetworkId=g),
                        lambda m, s=store_id: m.get(s, {}).get("State") == "AVAILABLE")
        assert sorted(scoped) == [store_id], (
            f"listing the {colour} network returned {len(scoped)} store(s), membership of own store "
            f"{store_id in scoped}, other network's store {other in scoped}"
        )
        item = scoped[store_id]
        for member in _MEMBERS:
            assert item.get(member) == got[member], (
                f"{colour} {member}: list item {item.get(member)!r} != get {got[member]!r}"
            )
        assert _tag_map(item.get("Tags", [])) == _tag_map(got["Tags"]), (
            f"{colour} tags: list item {item.get('Tags')!r} != get {got['Tags']!r}"
        )

    everything = _listed(nm)
    assert {red_store, blue_store} <= set(everything), (
        f"the unfiltered listing holds red {red_store in everything}, blue {blue_store in everything}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
