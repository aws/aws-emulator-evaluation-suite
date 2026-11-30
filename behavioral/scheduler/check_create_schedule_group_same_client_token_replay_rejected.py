"""create-schedule-group-same-client-token-replay-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-group-same-client-token-replay-rejected"
GROUP = "idempotency"
SERVICES = ["scheduler"]


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_group_gone(sch, name: str) -> None:
    """Poll GetScheduleGroup until the asynchronous delete has removed the group."""
    for attempt in range(10):
        try:
            sch.get_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"schedule group {name!r} was still readable after its delete")


def _drop_group(sch, name: str) -> None:
    sch.delete_schedule_group(Name=name)
    _wait_group_gone(sch, name)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _groups_named(sch, prefix: str) -> list[str]:
    names = []
    for page in sch.get_paginator("list_schedule_groups").paginate(NamePrefix=prefix):
        names.extend(g["Name"] for g in page["ScheduleGroups"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateScheduleGroup replayed with the same ClientToken and parameters is refused as a
    conflict, not answered idempotently; the held group keeps its dates and no second one appears.
    """
    sch = ctx.client("scheduler")
    group = ctx.unique_name("sim2real-behav-idem-grp-")
    token = uuid.uuid4().hex

    first = sch.create_schedule_group(Name=group, ClientToken=token)
    ctx.on_cleanup(_swallow_missing(lambda g=group: _drop_group(sch, g), "ResourceNotFoundException"))
    held = sch.get_schedule_group(Name=group)
    assert held["Arn"] == first["ScheduleGroupArn"], (
        f"GetScheduleGroup returned Arn {held['Arn']!r}, CreateScheduleGroup returned "
        f"{first['ScheduleGroupArn']!r}"
    )

    code, message = _refusal(lambda: sch.create_schedule_group(Name=group, ClientToken=token))
    assert (code, message) == ("ConflictException", f"Schedule group {group} already exists."), (
        f"the identical replay was refused with {code!r}: {message!r}"
    )

    after = sch.get_schedule_group(Name=group)
    for field in ("Arn", "State", "CreationDate", "LastModificationDate"):
        assert after[field] == held[field], (
            f"the refused replay changed the group's {field} from {held[field]!r} to {after[field]!r}"
        )
    listed = _groups_named(sch, group)
    assert listed == [group], f"ListScheduleGroups under the group's own name returned {listed!r}"

    # With the Name free again, the very same request, token included, creates the group anew.
    _drop_group(sch, group)
    again = sch.create_schedule_group(Name=group, ClientToken=token)
    assert again["ScheduleGroupArn"] == first["ScheduleGroupArn"], (
        f"recreating the freed Name returned Arn {again['ScheduleGroupArn']!r}"
    )
    renewed = sch.get_schedule_group(Name=group)
    assert renewed["CreationDate"] > held["CreationDate"], (
        f"the recreated group's CreationDate {renewed['CreationDate']!r} is not after the "
        f"first group's {held['CreationDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
