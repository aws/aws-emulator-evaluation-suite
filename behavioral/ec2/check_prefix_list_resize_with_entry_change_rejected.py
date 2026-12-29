"""prefix-list-resize-with-entry-change-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-list-resize-with-entry-change-rejected"
GROUP = "managed-prefix-lists"
SERVICES = ["ec2"]

_FIRST = ["172.20.10.0/24", "172.20.11.0/24"]
_EXTRA = "172.20.12.0/24"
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


def _cidrs(ec2, pl_id: str) -> set[str]:
    pages = ec2.get_paginator("get_managed_prefix_list_entries").paginate(PrefixListId=pl_id)
    return {e["Cidr"] for page in pages for e in page["Entries"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A request that adds entries and changes MaxEntries together is refused, as is an entry past
    the size; a resize alone keeps the version, after which the add lands as a new version.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/work-with-cust-managed-prefix-lists.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-plsize-")
    created = ec2.create_managed_prefix_list(
        PrefixListName=name,
        AddressFamily="IPv4",
        MaxEntries=2,
        Entries=[{"Cidr": c} for c in _FIRST],
        TagSpecifications=[{"ResourceType": "prefix-list",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["PrefixList"]
    pl_id = created["PrefixListId"]
    ctx.on_cleanup(_teardown(lambda p=pl_id: _delete_when_idle(ctx, ec2, p),
                             "InvalidPrefixListID.NotFound"))
    assert pl_id.startswith("pl-"), f"CreateManagedPrefixList returned id {pl_id!r}"

    pl = _settled(ctx, ec2, pl_id)
    assert (pl["Version"], pl["MaxEntries"]) == (1, 2), (
        f"a new list read version {pl['Version']!r} and size {pl['MaxEntries']!r}"
    )

    both = _refusal(lambda: ec2.modify_managed_prefix_list(
        PrefixListId=pl_id, CurrentVersion=1, MaxEntries=3, AddEntries=[{"Cidr": _EXTRA}]))
    assert both == (
        "InvalidParameterCombination",
        "You cannot modify these parameters together in the same request: "
        "AddEntries/RemoveEntries, MaxEntries",
    ), (
        f"changing entries and size in one request was refused with {both!r}"
    )

    over = _refusal(lambda: ec2.modify_managed_prefix_list(
        PrefixListId=pl_id, CurrentVersion=1, AddEntries=[{"Cidr": _EXTRA}]))
    assert over == (
        "PrefixListMaxEntriesExceeded",
        "You've reached the maximum number of entries for the prefix list. This modification "
        f"saves ({len(_FIRST) + 1}) entries and the maximum number of entries for this prefix "
        f"list is ({len(_FIRST)}).",
    ), (
        f"a third entry in a list of size 2 was refused with {over!r}"
    )

    pl = _settled(ctx, ec2, pl_id)
    held = _cidrs(ec2, pl_id)
    assert (pl["Version"], pl["MaxEntries"], held) == (1, 2, set(_FIRST)), (
        f"after both refusals the list read version {pl['Version']!r}, size "
        f"{pl['MaxEntries']!r}, entries {sorted(held)!r}"
    )

    ec2.modify_managed_prefix_list(PrefixListId=pl_id, MaxEntries=3)
    pl = _settled(ctx, ec2, pl_id)
    assert (pl["Version"], pl["MaxEntries"]) == (1, 3), (
        f"a resize alone left version {pl['Version']!r} and size {pl['MaxEntries']!r}, "
        "expected version 1 and size 3"
    )

    ec2.modify_managed_prefix_list(
        PrefixListId=pl_id, CurrentVersion=1, AddEntries=[{"Cidr": _EXTRA}])
    pl = _settled(ctx, ec2, pl_id)
    held = _cidrs(ec2, pl_id)
    assert (pl["Version"], held) == (2, set(_FIRST) | {_EXTRA}), (
        f"the add after the resize read version {pl['Version']!r}, entries {sorted(held)!r}"
    )
    first = {e["Cidr"] for e in ec2.get_managed_prefix_list_entries(
        PrefixListId=pl_id, TargetVersion=1)["Entries"]}
    assert first == set(_FIRST), f"version 1 now holds {sorted(first)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
