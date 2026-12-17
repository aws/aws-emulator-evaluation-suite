"""context-store-create-members-read-back-through-get-and-tagging."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "context-store-create-members-read-back-through-get-and-tagging"
GROUP = "context-store"
SERVICES = ["networkmanager"]

_DESCRIPTION_MAX = 256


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


def _tag_map(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A context store created with a 256-character description and three tags reads back each
    member through GetContextStore once AVAILABLE, and the tagging API lists the same tags on its ARN.
    """
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-csread-")
    network = nm.create_global_network(
        Description=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["GlobalNetwork"]
    gn_id = network["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _drop_network(nm, g))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    partition = network["GlobalNetworkArn"].split(":")[1]
    assert network["GlobalNetworkArn"] == f"arn:{partition}:networkmanager::{ctx.account}:global-network/{gn_id}", (
        f"global network ARN has the wrong form (length {len(network['GlobalNetworkArn'])})"
    )
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
    )

    description = (label + "-" + "~!Az09 " * 40)[:_DESCRIPTION_MAX]
    assert len(description) == _DESCRIPTION_MAX
    sent_tags = {"sim2real": CHECK, "team": "network-ops", "empty-value": ""}
    created = nm.create_context_store(
        GlobalNetworkId=gn_id, Description=description,
        Tags=[{"Key": k, "Value": v} for k, v in sent_tags.items()],
        ClientToken=str(uuid.uuid4()),
    )["ContextStore"]
    store_id = created["ContextStoreId"]
    ctx.on_cleanup(lambda s=store_id: _retire(nm, s))
    assert re.fullmatch(r"context-store-[0-9a-f]{8,17}", store_id), f"context store id {store_id!r}"

    got = _until(lambda: nm.get_context_store(ContextStoreId=store_id)["ContextStore"],
                 lambda cs: cs["State"] == "AVAILABLE", budget_s=600.0)
    expected_arn = f"arn:{partition}:networkmanager::{ctx.account}:context-store/{store_id}"
    assert got["ContextStoreArn"] == expected_arn, (
        f"GetContextStore ARN has the wrong form (length {len(got['ContextStoreArn'])})"
    )
    assert got["ContextStoreId"] == store_id, "GetContextStore returned another store's id"
    assert got["GlobalNetworkId"] == gn_id, f"store names network {got['GlobalNetworkId']!r}"
    assert got["Description"] == description, (
        f"description read back with {len(got['Description'])} characters: {got['Description']!r}"
    )
    assert _tag_map(got["Tags"]) == sent_tags, f"GetContextStore tags {got['Tags']!r}, sent {sent_tags!r}"
    assert got["CreatedAt"] == created["CreatedAt"], (
        f"CreatedAt changed between create {created['CreatedAt']!r} and get {got['CreatedAt']!r}"
    )

    listed = nm.list_tags_for_resource(ResourceArn=got["ContextStoreArn"])["TagList"]
    assert _tag_map(listed) == sent_tags, f"ListTagsForResource returned {listed!r}, sent {sent_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
