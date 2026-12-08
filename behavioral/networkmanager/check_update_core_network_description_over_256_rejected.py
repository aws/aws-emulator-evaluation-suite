"""update-core-network-description-over-256-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-core-network-description-over-256-rejected"
GROUP = "core-networks"
SERVICES = ["networkmanager"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_LIMIT = 256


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


def _settle(ctx, read, done, what: str):
    """Repeat ``read`` until ``done`` holds for its result; raise with that result at the deadline."""
    deadline = time.monotonic() + max(60.0, min(600.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` meets; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, it returned {result!r}")


def _core_or_none(nm, core_id: str):
    try:
        return nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateCoreNetwork stores a 256-character description and refuses a 257-character one,
    leaving the stored description as it was.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_UpdateCoreNetwork.html
    """
    nm = ctx.client("networkmanager")
    nf = "ResourceNotFoundException"

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-core-desc-"), Tags=_TAG
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(_teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), nf))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"

    def remove_core(cid: str) -> None:
        nm.delete_core_network(CoreNetworkId=cid)
        _settle(ctx, lambda: _core_or_none(nm, cid), lambda c: c is None,
                "core network deletion completes")

    core_id = nm.create_core_network(
        GlobalNetworkId=gn_id, Description="short description", Tags=_TAG
    )["CoreNetwork"]["CoreNetworkId"]
    ctx.on_cleanup(_teardown(lambda: remove_core(core_id), nf))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", core_id), f"core network id {core_id!r}"

    def read() -> dict:
        core = _core_or_none(nm, core_id)
        assert core is not None, "the core network disappeared before it was deleted"
        return core

    _settle(ctx, read, lambda c: c["State"] == "AVAILABLE", "core network AVAILABLE")

    at_limit = ("core network " * 20)[:_LIMIT - 1] + "z"
    assert len(at_limit) == _LIMIT, f"built a {len(at_limit)}-character description"
    updated = nm.update_core_network(CoreNetworkId=core_id, Description=at_limit)["CoreNetwork"]
    assert updated["CoreNetworkId"] == core_id, f"update answered for {updated.get('CoreNetworkId')!r}"
    assert updated["GlobalNetworkId"] == gn_id, f"update moved to {updated.get('GlobalNetworkId')!r}"
    assert updated.get("Description") == at_limit, (
        f"update echoed a {len(updated.get('Description') or '')}-character description"
    )
    stored = _settle(ctx, read,
                     lambda c: c["State"] == "AVAILABLE" and c.get("Description") == at_limit,
                     "core network reads the 256-character description")
    assert _TAG[0] in stored.get("Tags", []), f"the update dropped the tags: {stored.get('Tags')!r}"

    over = at_limit + "z"
    got = _refused(lambda: nm.update_core_network(CoreNetworkId=core_id, Description=over))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    assert got == expected, f"a {len(over)}-character description gave {got!r}"

    kept = read()
    assert kept.get("Description") == at_limit, (
        f"the refused update changed the description to {kept.get('Description')!r}"
    )
    assert kept["State"] == "AVAILABLE", f"the refused update left the state {kept['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
