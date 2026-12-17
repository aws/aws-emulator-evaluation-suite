"""second-core-network-in-global-network-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-core-network-in-global-network-rejected"
GROUP = "core-networks"
SERVICES = ["networkmanager"]

_NF = "ResourceNotFoundException"
_TAKEN = "Global Network ID is already associated with another core network."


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


def _poll(ctx, read, done, what: str):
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


def _state(nm, cn_id: str) -> str:
    try:
        return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NF:
            return "GONE"
        raise


def _in_global_network(nm, gn_id: str) -> list:
    """The ids of every listed core network that belongs to ``gn_id``."""
    return sorted(
        s["CoreNetworkId"]
        for page in nm.get_paginator("list_core_networks").paginate()
        for s in page["CoreNetworks"]
        if s["GlobalNetworkId"] == gn_id
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A global network holds one core network: a second CreateCoreNetwork in it is refused with
    ValidationException naming globalNetworkId, and succeeds once the first core network is gone.

    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-quotas.html
    """
    nm = ctx.client("networkmanager")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-nm-onecore-"), Tags=tag
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), _NF))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    def drop(cid: str) -> None:
        if _state(nm, cid) != "GONE":
            nm.delete_core_network(CoreNetworkId=cid)
        _poll(ctx, lambda: _state(nm, cid), lambda s: s == "GONE", f"{cid} deletion completes")

    first = nm.create_core_network(GlobalNetworkId=gn_id, Description="first",
                                   Tags=tag)["CoreNetwork"]["CoreNetworkId"]
    ctx.on_cleanup(_teardown(lambda: drop(first), _NF))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", first), f"core network id {first!r}"
    _poll(ctx, lambda: _state(nm, first), lambda s: s == "AVAILABLE", "first core network AVAILABLE")

    try:
        extra = nm.create_core_network(GlobalNetworkId=gn_id, Description="second", Tags=tag)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
        assert got == ("ValidationException", _TAKEN), f"second core network refused with {got!r}"
        assert exc.response.get("Reason") == "FieldValidationFailed", (
            f"refusal Reason {exc.response.get('Reason')!r}"
        )
        assert exc.response.get("Fields") == [{"Name": "globalNetworkId", "Message": _TAKEN}], (
            f"refusal Fields {exc.response.get('Fields')!r}"
        )
    else:
        extra_id = extra["CoreNetwork"]["CoreNetworkId"]
        ctx.on_cleanup(_teardown(lambda: drop(extra_id), _NF))
        raise AssertionError(f"a second core network was created in the global network: {extra!r}")

    listed = _poll(ctx, lambda: _in_global_network(nm, gn_id), lambda ids: ids == [first],
                   "the global network lists only its first core network")
    assert listed == [first], f"core networks in the global network: {listed!r}"

    drop(first)
    replacement = nm.create_core_network(GlobalNetworkId=gn_id, Description="replacement",
                                         Tags=tag)["CoreNetwork"]["CoreNetworkId"]
    ctx.on_cleanup(_teardown(lambda: drop(replacement), _NF))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", replacement), (
        f"replacement core network id {replacement!r}"
    )
    assert replacement != first, "the replacement core network reused the deleted id"
    listed = _poll(ctx, lambda: _in_global_network(nm, gn_id), lambda ids: ids == [replacement],
                   "the global network lists only its replacement core network")
    assert listed == [replacement], f"core networks in the global network: {listed!r}"
    drop(replacement)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
