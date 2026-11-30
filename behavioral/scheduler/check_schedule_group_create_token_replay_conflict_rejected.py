"""schedule-group-create-token-replay-conflict-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-group-create-token-replay-conflict-rejected"
GROUP = "idempotency"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the group is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` raises; a success fails the check, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _until_group_gone(sch, name: str) -> None:
    """Poll GetScheduleGroup until not-found: a group passes through DELETING first."""
    for _ in range(25):
        try:
            sch.get_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule group {name!r} was still readable 50 s after its delete")


def _groups_named(sch, name: str) -> list[dict]:
    pages = sch.get_paginator("list_schedule_groups").paginate(NamePrefix=name)
    return [g for page in pages for g in page["ScheduleGroups"] if g["Name"] == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tagged CreateScheduleGroup replayed with its own ClientToken and identical parameters is
    refused as a concurrent modification, not answered from the first call; the group is unchanged.
    """
    sch = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-grp-ctok-")
    token = ctx.unique_name("ctok-")
    group_tags = [{"Key": "sim2real", "Value": CHECK}]

    def create():
        return sch.create_schedule_group(Name=name, Tags=group_tags, ClientToken=token)

    first = create()
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule_group(Name=name), "ResourceNotFoundException")
    )
    arn = first["ScheduleGroupArn"]
    before = sch.get_schedule_group(Name=name)

    got = _refusal(create)
    assert got == ("ConflictException", f"Schedule group {arn} was modified concurrently."), (
        f"the identical replay answered {got!r}"
    )

    after = sch.get_schedule_group(Name=name)
    for member in ("Arn", "State", "CreationDate", "LastModificationDate"):
        assert after[member] == before[member], (
            f"the refused replay changed {member}: {before[member]!r} -> {after[member]!r}"
        )
    held = _groups_named(sch, name)
    assert len(held) == 1, f"ListScheduleGroups shows {len(held)} groups named like the replayed one"
    pairs = {(t["Key"], t["Value"]) for t in sch.list_tags_for_resource(ResourceArn=arn)["Tags"]}
    assert pairs == {("sim2real", CHECK)}, f"the group's tags became {sorted(pairs)!r}"

    # Once the Name is free again, the identical call with the same token creates a new group.
    sch.delete_schedule_group(Name=name)
    _until_group_gone(sch, name)
    again = create()
    assert again["ScheduleGroupArn"] == arn, (
        f"the re-create returned Arn {again['ScheduleGroupArn']!r}, expected the name's Arn {arn!r}"
    )
    renewed = sch.get_schedule_group(Name=name)
    assert renewed["State"] == "ACTIVE", f"the re-created group is in state {renewed['State']!r}"
    assert renewed["CreationDate"] > before["CreationDate"], (
        f"the re-created group's CreationDate {renewed['CreationDate']!r} is not later than "
        f"the first group's {before['CreationDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
