"""modify-instance-event-window-rewrites-every-field-but-its-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-event-window-rewrites-every-field-but-its-id"
GROUP = "instance-event-windows"
SERVICES = ["ec2"]

_FIRST_RANGES = [{"StartWeekDay": "monday", "StartHour": 1, "EndWeekDay": "monday", "EndHour": 6}]
_CRON = "* 21-23 * * 2,3"
_LAST_RANGES = [
    {"StartWeekDay": "friday", "StartHour": 2, "EndWeekDay": "friday", "EndHour": 5},
    {"StartWeekDay": "sunday", "StartHour": 10, "EndWeekDay": "sunday", "EndHour": 13},
]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the given not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _window(ec2, window_id: str) -> dict:
    found = ec2.describe_instance_event_windows(InstanceEventWindowIds=[window_id])[
        "InstanceEventWindows"
    ]
    assert len(found) == 1, f"describing one window id returned {len(found)} windows"
    return found[0]


def _settle(ec2, ctx, window_id: str, done) -> dict:
    """Read the window until ``done(window)`` holds and it is active; raise on timeout."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        window = _window(ec2, window_id)
        if window.get("State") == "active" and done(window):
            return window
        if time.monotonic() > deadline:
            raise AssertionError(
                f"window did not settle within {budget:.0f}s: state={window.get('State')!r} "
                f"name={window.get('Name')!r} cron={window.get('CronExpression')!r} "
                f"ranges={window.get('TimeRanges')!r}"
            )
        time.sleep(2)


def _ranges(window: dict) -> list:
    return sorted(
        (r["StartWeekDay"], r["StartHour"], r["EndWeekDay"], r["EndHour"])
        for r in window.get("TimeRanges") or []
    )


def _expected(ranges: list) -> list:
    return sorted((r["StartWeekDay"], r["StartHour"], r["EndWeekDay"], r["EndHour"]) for r in ranges)


def _ids_named(ec2, name: str) -> list:
    ids = []
    for page in ec2.get_paginator("describe_instance_event_windows").paginate(
        Filters=[{"Name": "event-window-name", "Values": [name]}]
    ):
        ids.extend(w["InstanceEventWindowId"] for w in page["InstanceEventWindows"])
    return ids


def _tag_map(window: dict) -> dict:
    return {t["Key"]: t["Value"] for t in window.get("Tags") or []}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyInstanceEventWindow can rename a window and swap its schedule between time ranges
    and a cron expression, each swap clearing the other form, while the id and tags stay fixed.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/event-windows.html
    """
    ec2 = ctx.client("ec2")
    first_name = ctx.unique_name("sim2real-iew-a-")
    second_name = ctx.unique_name("sim2real-iew-b-")
    labels = {"sim2real": CHECK, "Name": first_name}

    created = ec2.create_instance_event_window(
        Name=first_name,
        TimeRanges=_FIRST_RANGES,
        TagSpecifications=[{
            "ResourceType": "instance-event-window",
            "Tags": [{"Key": k, "Value": v} for k, v in labels.items()],
        }],
    )["InstanceEventWindow"]
    window_id = created["InstanceEventWindowId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_instance_event_window(InstanceEventWindowId=window_id, ForceDelete=True),
        "InvalidInstanceEventWindowIDNotFound",
    ))
    assert window_id.startswith("iew-"), f"window id has an unexpected shape: {window_id[:4]!r}"
    start = _settle(ec2, ctx, window_id, lambda w: _ranges(w) == _expected(_FIRST_RANGES))
    assert start["Name"] == first_name, f"new window name read back as {start['Name']!r}"

    # One request renames the window and replaces its time ranges with a cron expression.
    renamed = ec2.modify_instance_event_window(
        InstanceEventWindowId=window_id, Name=second_name, CronExpression=_CRON
    )["InstanceEventWindow"]
    assert renamed["InstanceEventWindowId"] == window_id, "the modify response names another window id"
    cron_view = _settle(ec2, ctx, window_id, lambda w: w.get("CronExpression") == _CRON)
    assert cron_view["InstanceEventWindowId"] == window_id, "the window id changed on modify"
    assert cron_view["Name"] == second_name, (
        f"name after the rename reads {cron_view['Name']!r}, expected the new name"
    )
    assert _ranges(cron_view) == [], (
        f"a cron schedule should replace the time ranges, still read {_ranges(cron_view)!r}"
    )
    assert _tag_map(cron_view) == labels, f"tags changed on modify: {_tag_map(cron_view)!r}"

    # A schedule-only modify leaves the name alone and clears the cron expression.
    ec2.modify_instance_event_window(InstanceEventWindowId=window_id, TimeRanges=_LAST_RANGES)
    range_view = _settle(ec2, ctx, window_id, lambda w: _ranges(w) == _expected(_LAST_RANGES))
    assert range_view["Name"] == second_name, (
        f"a modify that named no Name changed it to {range_view['Name']!r}"
    )
    assert not range_view.get("CronExpression"), (
        f"time ranges should replace the cron expression, still read "
        f"{range_view.get('CronExpression')!r}"
    )
    assert _tag_map(range_view) == labels, f"tags changed on modify: {_tag_map(range_view)!r}"

    new_hits = _ids_named(ec2, second_name)
    assert new_hits == [window_id], (
        f"filtering by the new name found {len(new_hits)} window(s), expected only this one"
    )
    old_hits = _ids_named(ec2, first_name)
    assert old_hits == [], f"the old name still finds {len(old_hits)} window(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
