"""prefix-list-remove-of-an-absent-entry-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-list-remove-of-an-absent-entry-rejected"
GROUP = "managed-prefix-lists"
SERVICES = ["ec2"]

_KEPT = "100.66.4.0/24"
_DROPPED = "100.66.5.0/24"
_NEVER_ADDED = "100.66.6.0/24"
_SETTLED = {"create-complete", "modify-complete"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_when_idle(ctx, ec2, pl_id: str) -> None:
    """Delete the list once no create or modify is still running on it."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 30)))
    while True:
        state = ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"][0]["State"]
        if not state.endswith("-in-progress") or time.monotonic() >= deadline:
            break
        time.sleep(2)
    ec2.delete_managed_prefix_list(PrefixListId=pl_id)


def _settled(ctx, ec2, pl_id: str) -> dict:
    """The prefix list once its last create or modify has finished."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        pl = ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"][0]
        if pl["State"] in _SETTLED:
            return pl
        assert pl["State"].endswith("-in-progress"), (
            f"prefix list reached state {pl['State']!r}: {pl.get('StateMessage')!r}"
        )
        if time.monotonic() >= deadline:
            raise AssertionError(f"prefix list still {pl['State']!r} at the deadline")
        time.sleep(2)


def _entries(ec2, pl_id: str, version: int | None = None) -> set[str]:
    extra = {} if version is None else {"TargetVersion": version}
    pages = ec2.get_paginator("get_managed_prefix_list_entries").paginate(
        PrefixListId=pl_id, **extra)
    return {e["Cidr"] for page in pages for e in page["Entries"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Removing a CIDR the prefix list does not hold is refused and leaves the version alone, while
    removing one it holds makes a new version and the earlier version still lists the CIDR.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html
    """
    ec2 = ctx.client("ec2")
    pl_id = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-plrm-"),
        AddressFamily="IPv4",
        MaxEntries=3,
        Entries=[{"Cidr": _KEPT}, {"Cidr": _DROPPED}],
        TagSpecifications=[{"ResourceType": "prefix-list",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["PrefixList"]["PrefixListId"]
    ctx.on_cleanup(_teardown(lambda p=pl_id: _delete_when_idle(ctx, ec2, p),
                             "InvalidPrefixListID.NotFound"))
    assert pl_id.startswith("pl-"), f"CreateManagedPrefixList returned id {pl_id!r}"
    pl = _settled(ctx, ec2, pl_id)
    assert pl["Version"] == 1, f"a new prefix list read version {pl['Version']!r}"

    got = _refusal(lambda: ec2.modify_managed_prefix_list(
        PrefixListId=pl_id, CurrentVersion=1, RemoveEntries=[{"Cidr": _NEVER_ADDED}]))
    assert got == (
        "InvalidPrefixListModification",
        f"The specified entry with the CIDR ({_NEVER_ADDED}) does not exist.",
    ), (
        f"removing a CIDR the list never held was refused with {got!r}"
    )
    pl = _settled(ctx, ec2, pl_id)
    held = _entries(ec2, pl_id)
    assert (pl["Version"], held) == (1, {_KEPT, _DROPPED}), (
        f"after the refused removal the list read version {pl['Version']!r}, "
        f"entries {sorted(held)!r}"
    )

    ec2.modify_managed_prefix_list(
        PrefixListId=pl_id, CurrentVersion=1, RemoveEntries=[{"Cidr": _DROPPED}])
    pl = _settled(ctx, ec2, pl_id)
    held = _entries(ec2, pl_id)
    assert (pl["Version"], held) == (2, {_KEPT}), (
        f"removing a held CIDR left version {pl['Version']!r}, entries {sorted(held)!r}"
    )
    earlier = _entries(ec2, pl_id, version=1)
    assert earlier == {_KEPT, _DROPPED}, f"version 1 now lists {sorted(earlier)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
