"""list-schedule-groups-item-matches-get-schedule-group."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedule-groups-item-matches-get-schedule-group"
GROUP = "listing"
SERVICES = ["scheduler"]

_SHARED_FIELDS = ("Arn", "CreationDate", "LastModificationDate", "Name", "State")
_LIST_POLL_S = 60.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on ``not_found`` codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(scheduler, prefix: str) -> dict:
    """Every ListScheduleGroups item under ``prefix``, across all pages, keyed by Name."""
    pages = scheduler.get_paginator("list_schedule_groups").paginate(NamePrefix=prefix)
    return {g["Name"]: g for page in pages for g in page["ScheduleGroups"]}


def _poll_listed(scheduler, prefix: str, names: set) -> dict:
    """The listing once it holds every name in ``names``; raises when it never does."""
    deadline = time.monotonic() + _LIST_POLL_S
    while True:
        items = _listed(scheduler, prefix)
        if names <= set(items):
            return items
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListScheduleGroups under {prefix!r} shows {sorted(items)!r}, "
                f"missing {sorted(names - set(items))!r} after {_LIST_POLL_S:.0f}s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each of two schedule groups, its ListScheduleGroups item and GetScheduleGroup agree on
    Arn, CreationDate, LastModificationDate, Name and State, and the prefix lists only them.
    """
    scheduler = ctx.client("scheduler")
    prefix = ctx.unique_name("sim2real-grp-view-")
    names = {f"{prefix}-east", f"{prefix}-west"}
    for group in sorted(names):
        scheduler.create_schedule_group(
            Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(_teardown(
            lambda g=group: scheduler.delete_schedule_group(Name=g), "ResourceNotFoundException"
        ))

    items = _poll_listed(scheduler, prefix, names)
    assert set(items) == names, (
        f"the prefix {prefix!r} lists {sorted(items)!r}, expected exactly {sorted(names)!r}"
    )
    for group in sorted(names):
        got = scheduler.get_schedule_group(Name=group)
        item = items[group]
        missing = [f for f in _SHARED_FIELDS if f not in item or f not in got]
        assert not missing, f"{group}: fields absent from the list item or the get: {missing!r}"
        differ = {f: (item[f], got[f]) for f in _SHARED_FIELDS if item[f] != got[f]}
        assert not differ, f"{group}: list item and GetScheduleGroup disagree: {differ!r}"
        assert got["State"] == "ACTIVE", f"{group}: a new group is {got['State']!r}"
        assert got["Arn"] == (
            f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/{group}"
        ), f"{group}: GetScheduleGroup Arn has an unexpected form"
        assert got["CreationDate"] <= got["LastModificationDate"], (
            f"{group}: CreationDate {got['CreationDate']!r} is after "
            f"LastModificationDate {got['LastModificationDate']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
