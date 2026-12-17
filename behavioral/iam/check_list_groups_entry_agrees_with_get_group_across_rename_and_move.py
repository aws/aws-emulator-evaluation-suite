"""list-groups-entry-agrees-with-get-group-across-rename-and-move."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-groups-entry-agrees-with-get-group-across-rename-and-move"
GROUP = "list-get-agreement"
SERVICES = ["iam"]

_FIELDS = ("Arn", "CreateDate", "GroupId", "GroupName", "Path")


def _drop_group(iam, name: str):
    """Delete group ``name``; a group already gone (renamed away or deleted) is fine."""

    def undo() -> None:
        try:
            iam.delete_group(GroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


def _listed(iam, prefix: str) -> dict:
    """Every group ListGroups returns under ``prefix``, keyed by name, across all pages."""
    found = {}
    for page in iam.get_paginator("list_groups").paginate(PathPrefix=prefix):
        for entry in page["Groups"]:
            found[entry["GroupName"]] = entry
    return found


def _wait_listed(iam, prefix: str, want: str, present: bool, budget_s: float = 60.0) -> dict:
    """Poll ListGroups under ``prefix`` until ``want`` is (or is no longer) listed."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _listed(iam, prefix)
        if (want in found) == present:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s ListGroups under the path prefix still "
                f"{'lacks' if present else 'holds'} the group; listed {sorted(found)!r}"
            )
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's ListGroups entry carries the same Arn, CreateDate, GroupId, GroupName and Path as
    GetGroup, and both follow an UpdateGroup rename and path move with GroupId and CreateDate kept.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListGroups.html
    """
    iam = ctx.client("iam")
    root = "/" + ctx.unique_name("sim2real-grp-tree-") + "/"
    old_path, new_path = root + "first/", root + "second/"
    old_name = ctx.unique_name("sim2real-grp-a-")
    new_name = ctx.unique_name("sim2real-grp-b-")

    created = iam.create_group(GroupName=old_name, Path=old_path)["Group"]
    ctx.on_cleanup(_drop_group(iam, old_name))

    listed = _wait_listed(iam, old_path, old_name, present=True)[old_name]
    got = iam.get_group(GroupName=old_name)["Group"]
    for field in _FIELDS:
        assert listed[field] == got[field], (
            f"{field}: ListGroups has {listed[field]!r}, GetGroup has {got[field]!r}"
        )
    want_arn = f"arn:aws:iam::{ctx.account}:group{old_path}{old_name}"
    assert got["Arn"] == want_arn, f"GetGroup Arn {got['Arn']!r}, expected {want_arn!r}"
    assert got["Path"] == old_path, f"GetGroup Path {got['Path']!r}, expected {old_path!r}"
    assert got["GroupId"] == created["GroupId"], (
        f"GetGroup GroupId {got['GroupId']!r} differs from CreateGroup's {created['GroupId']!r}"
    )

    iam.update_group(GroupName=old_name, NewGroupName=new_name, NewPath=new_path)
    ctx.on_cleanup(_drop_group(iam, new_name))

    moved = _wait_listed(iam, new_path, new_name, present=True)[new_name]
    after = iam.get_group(GroupName=new_name)["Group"]
    for field in _FIELDS:
        assert moved[field] == after[field], (
            f"after the move, {field}: ListGroups has {moved[field]!r}, GetGroup has {after[field]!r}"
        )
    want_new_arn = f"arn:aws:iam::{ctx.account}:group{new_path}{new_name}"
    assert after["Arn"] == want_new_arn, f"moved Arn {after['Arn']!r}, expected {want_new_arn!r}"
    assert after["Path"] == new_path, f"moved Path {after['Path']!r}, expected {new_path!r}"
    assert after["GroupId"] == got["GroupId"], (
        f"GroupId changed across the rename: {got['GroupId']!r} -> {after['GroupId']!r}"
    )
    assert after["CreateDate"] == got["CreateDate"], (
        f"CreateDate changed across the rename: {got['CreateDate']!r} -> {after['CreateDate']!r}"
    )

    left_behind = _wait_listed(iam, old_path, old_name, present=False)
    assert new_name not in left_behind, (
        f"the moved group still lists under its old path: {sorted(left_behind)!r}"
    )
    code, message = _refusal(lambda: iam.get_group(GroupName=old_name))
    assert (code, message) == ("NoSuchEntity", f"The group with name {old_name} cannot be found."), (
        f"GetGroup by the name given up in the rename answered {code!r}: {message!r}"
    )


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
