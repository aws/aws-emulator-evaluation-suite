"""core-network-summary-tracks-get-through-update-and-retag."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "core-network-summary-tracks-get-through-update-and-retag"
GROUP = "core-networks"
SERVICES = ["networkmanager"]

_NF = "ResourceNotFoundException"
_FIELDS = ("CoreNetworkArn", "CoreNetworkId", "Description", "GlobalNetworkId", "State", "Tags")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, read, done, what: str):
    """Poll ``read`` every 2 s until ``done`` holds for its value; raise with the last value."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(420.0, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _view(record: dict) -> dict:
    """The six fields both operations report, with Tags as a key-sorted list."""
    out = {f: record.get(f) for f in _FIELDS}
    out["Tags"] = sorted(record.get("Tags", []), key=lambda t: t["Key"])
    return out


def _both(nm, cn_id: str) -> tuple:
    """(GetCoreNetwork view, the ListCoreNetworks views of ``cn_id``)."""
    got = _view(nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"])
    return got, _listed(nm, cn_id)


def _listed(nm, cn_id: str) -> list:
    """Every ListCoreNetworks view of ``cn_id`` across all pages."""
    return [
        _view(s)
        for page in nm.get_paginator("list_core_networks").paginate()
        for s in page["CoreNetworks"]
        if s["CoreNetworkId"] == cn_id
    ]


def _gone(nm, cn_id: str) -> bool:
    try:
        nm.get_core_network(CoreNetworkId=cn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NF:
            return True
        raise
    return False


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListCoreNetworks summary agrees with GetCoreNetwork on ARN, ids, description, state and
    tags, and follows both views through a description update, a tag added and a tag removed.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_ListCoreNetworks.html
    """
    nm = ctx.client("networkmanager")
    own = {"Key": "sim2real", "Value": CHECK}
    first_desc = ctx.unique_name("sim2real-nm-cnview-a-")
    second_desc = ctx.unique_name("sim2real-nm-cnview-b-")

    gn = nm.create_global_network(Description=first_desc, Tags=[own])["GlobalNetwork"]
    gn_id = gn["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), _NF))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    cn = nm.create_core_network(GlobalNetworkId=gn_id, Description=first_desc,
                                Tags=[own])["CoreNetwork"]
    cn_id = cn["CoreNetworkId"]

    def drop_core() -> None:
        nm.delete_core_network(CoreNetworkId=cn_id)
        _settle(ctx, lambda: _gone(nm, cn_id), bool, "core network deletion completes")

    ctx.on_cleanup(_teardown(drop_core, _NF))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), f"core network id {cn_id!r}"
    cn_arn = cn["CoreNetworkArn"]
    partition = gn["GlobalNetworkArn"].split(":")[1]
    assert cn_arn == f"arn:{partition}:networkmanager::{ctx.account}:core-network/{cn_id}", (
        f"core network ARN has the wrong form: {cn_arn!r}"
    )

    stages = [
        ("created", first_desc, [own]),
        ("described anew", second_desc, [own]),
        ("tagged", second_desc, sorted([own, {"Key": "team", "Value": "blue"}],
                                       key=lambda t: t["Key"])),
        ("untagged", second_desc, [own]),
    ]
    for stage, desc, want_tags in stages:
        if stage == "described anew":
            upd = nm.update_core_network(CoreNetworkId=cn_id, Description=desc)["CoreNetwork"]
            assert upd["Description"] == desc, f"update answered {upd['Description']!r}"
        elif stage == "tagged":
            nm.tag_resource(ResourceArn=cn_arn, Tags=[{"Key": "team", "Value": "blue"}])
        elif stage == "untagged":
            nm.untag_resource(ResourceArn=cn_arn, TagKeys=["team"])
        want = {"CoreNetworkArn": cn_arn, "CoreNetworkId": cn_id, "Description": desc,
                "GlobalNetworkId": gn_id, "State": "AVAILABLE", "Tags": want_tags}
        got, listed = _settle(
            ctx, lambda: _both(nm, cn_id),
            lambda r, w=want: r[0] == w and r[1] == [w],
            f"both views of the core network show the {stage} state",
        )
        assert got == want, f"{stage}: GetCoreNetwork shows {got!r}, expected {want!r}"
        assert listed == [got], (
            f"{stage}: ListCoreNetworks rows {listed!r} disagree with GetCoreNetwork {got!r}"
        )

    drop_core()
    got = _settle(ctx, lambda: _listed(nm, cn_id),
                  lambda rows: rows == [], "the deleted core network leaves ListCoreNetworks")
    assert got == [], f"ListCoreNetworks still lists the deleted core network: {got!r}"
    try:
        nm.get_core_network(CoreNetworkId=cn_id)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert err == (_NF, "Resource not found."), f"read of the deleted core network: {err!r}"
    else:
        raise AssertionError("GetCoreNetwork still answers for the deleted core network")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
