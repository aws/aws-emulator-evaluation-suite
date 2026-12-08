"""list-core-networks-lists-own-core-network-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-core-networks-lists-own-core-network-until-deleted"
GROUP = "core-networks"
SERVICES = ["networkmanager"]

_TAG = {"Key": "sim2real", "Value": CHECK}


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


def _until(ctx, read, done, what: str):
    """Poll ``read`` until ``done`` accepts its value; past the deadline raise with that value."""
    deadline = time.monotonic() + max(60.0, min(600.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _listed(nm, core_id: str) -> list:
    """Every summary ListCoreNetworks returns for ``core_id``, across all pages."""
    return [
        s
        for page in nm.get_paginator("list_core_networks").paginate()
        for s in page["CoreNetworks"]
        if s["CoreNetworkId"] == core_id
    ]


def _state_or_gone(nm, core_id: str) -> str:
    try:
        return nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCoreNetworks summarises an owned core network with its ARN, global network, owner,
    state, description and tags, and stops listing it once the core network is deleted.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_ListCoreNetworks.html
    Reference: https://docs.aws.amazon.com/cli/latest/userguide/cli_networkmanager_code_examples.html
    """
    nm = ctx.client("networkmanager")
    owner = ctx.client("sts").get_caller_identity()["Account"]
    nf = "ResourceNotFoundException"

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-core-list-"), Tags=[_TAG]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), nf))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    def drop_core(cid: str) -> None:
        nm.delete_core_network(CoreNetworkId=cid)
        _until(ctx, lambda: _state_or_gone(nm, cid), lambda s: s == "GONE",
               "core network deletion completes")

    core = nm.create_core_network(
        GlobalNetworkId=gn_id, Description="listed core network", Tags=[_TAG]
    )["CoreNetwork"]
    core_id = core["CoreNetworkId"]
    ctx.on_cleanup(_teardown(lambda: drop_core(core_id), nf))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", core_id), f"core network id {core_id!r}"

    _until(ctx, lambda: _state_or_gone(nm, core_id), lambda s: s == "AVAILABLE",
           "core network AVAILABLE")
    described = nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]

    summaries = _until(ctx, lambda: _listed(nm, core_id), lambda found: len(found) == 1,
                       "ListCoreNetworks lists the core network once")
    summary = summaries[0]
    expected_arn = f"arn:aws:networkmanager::{owner}:core-network/{core_id}"
    assert summary["CoreNetworkArn"] == expected_arn == described["CoreNetworkArn"], (
        f"summary ARN {summary['CoreNetworkArn']!r}, described {described['CoreNetworkArn']!r}"
    )
    assert summary["GlobalNetworkId"] == gn_id, f"summary global network {summary['GlobalNetworkId']!r}"
    assert summary["OwnerAccountId"] == owner, "summary OwnerAccountId is not the calling account"
    assert summary["State"] == "AVAILABLE", f"summary state {summary['State']!r}"
    assert summary.get("Description") == "listed core network", (
        f"summary description {summary.get('Description')!r}"
    )
    assert _TAG in summary.get("Tags", []), f"summary tags {summary.get('Tags')!r}"

    first_page = nm.list_core_networks(MaxResults=1)["CoreNetworks"]
    assert len(first_page) == 1, f"MaxResults=1 returned {len(first_page)} core networks"

    drop_core(core_id)
    _until(ctx, lambda: _listed(nm, core_id), lambda found: not found,
           "ListCoreNetworks stops listing the deleted core network")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
