"""prefix-list-add-of-a-held-cidr-replaces-its-description."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-list-add-of-a-held-cidr-replaces-its-description"
GROUP = "managed-prefix-lists"
SERVICES = ["ec2"]

_HELD = "100.71.20.0/24"
_OTHER = "100.71.21.0/24"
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


def _described(ec2, pl_id: str, version: int | None = None) -> dict:
    """CIDR -> description at the latest or the given version."""
    extra = {} if version is None else {"TargetVersion": version}
    pages = ec2.get_paginator("get_managed_prefix_list_entries").paginate(
        PrefixListId=pl_id, **extra)
    return {e["Cidr"]: e.get("Description") for page in pages for e in page["Entries"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding a CIDR the prefix list already holds replaces that entry's description in a new
    version without adding a row, and the earlier version keeps the original description.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html
    """
    ec2 = ctx.client("ec2")
    pl_id = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-pldup-"),
        AddressFamily="IPv4",
        MaxEntries=2,
        Entries=[{"Cidr": _HELD, "Description": "original"}, {"Cidr": _OTHER}],
        TagSpecifications=[{"ResourceType": "prefix-list",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["PrefixList"]["PrefixListId"]
    ctx.on_cleanup(_teardown(lambda p=pl_id: _delete_when_idle(ctx, ec2, p),
                             "InvalidPrefixListID.NotFound"))
    assert pl_id.startswith("pl-"), f"CreateManagedPrefixList returned id {pl_id!r}"
    pl = _settled(ctx, ec2, pl_id)
    assert pl["Version"] == 1, f"a new prefix list read version {pl['Version']!r}"

    # The list is full, so the add fits only if it counts as the held entry rather than a new one.
    ec2.modify_managed_prefix_list(
        PrefixListId=pl_id, CurrentVersion=1,
        AddEntries=[{"Cidr": _HELD, "Description": "replacement"}])
    pl = _settled(ctx, ec2, pl_id)
    latest = _described(ec2, pl_id)
    assert (pl["Version"], pl["MaxEntries"]) == (2, 2), (
        f"the re-add read version {pl['Version']!r}, size {pl['MaxEntries']!r}"
    )
    assert latest == {_HELD: "replacement", _OTHER: None}, (
        f"after re-adding a held CIDR the latest version holds {latest!r}"
    )
    first = _described(ec2, pl_id, version=1)
    assert first == {_HELD: "original", _OTHER: None}, f"version 1 now holds {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
