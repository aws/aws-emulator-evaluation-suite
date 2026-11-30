"""maintenance-window-get-returns-create-members-and-offset-next-run."""
from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-get-returns-create-members-and-offset-next-run"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

_ZONE = "America/Los_Angeles"


def _remove_window(ssm, window_id: str):
    def _go() -> None:
        try:
            ssm.delete_maintenance_window(WindowId=window_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DoesNotExistException":
                raise

    return _go


def _second_sunday_2am(year: int, month: int, zone: ZoneInfo) -> dt.datetime:
    first = dt.date(year, month, 1)
    day = first + dt.timedelta(days=(6 - first.weekday()) % 7 + 7)
    return dt.datetime(day.year, day.month, day.day, 2, tzinfo=zone)


def _start_and_first_cron(zone: ZoneInfo) -> tuple[dt.datetime, dt.datetime]:
    """A local midnight about ten days ahead, clear of any offset run, and the first SUN#2 02:00
    on or after it."""
    day = (dt.datetime.now(zone) + dt.timedelta(days=10)).date()
    while True:
        start = dt.datetime(day.year, day.month, day.day, tzinfo=zone)
        this_month = _second_sunday_2am(day.year, day.month, zone)
        if not this_month <= start <= this_month + dt.timedelta(days=3):
            break
        day += dt.timedelta(days=4)
    if this_month >= start:
        return start, this_month
    year, month = (day.year + 1, 1) if day.month == 12 else (day.year, day.month + 1)
    return start, _second_sunday_2am(year, month, zone)


def _parse(stamp: str) -> dt.datetime:
    return dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """GetMaintenanceWindow returns each member CreateMaintenanceWindow set, and its next run is the
    first second-Sunday 02:00 after StartDate pushed by ScheduleOffset days, in ScheduleTimezone.
    """
    ssm = ctx.client("ssm")
    zone = ZoneInfo(_ZONE)
    start, first_cron = _start_and_first_cron(zone)
    end = start + dt.timedelta(days=75)
    sent = {
        "Name": ctx.unique_name("sim2real-mwfields-"),
        "Description": "Monthly window, two days after the second Sunday",
        "Schedule": "cron(0 2 ? * SUN#2 *)",
        "ScheduleTimezone": _ZONE,
        "ScheduleOffset": 2,
        "Duration": 3,
        "Cutoff": 1,
        "AllowUnassociatedTargets": True,
        "StartDate": start.isoformat(),
        "EndDate": end.isoformat(),
    }
    sent_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "cadence", "Value": "monthly"}]
    window_id = ssm.create_maintenance_window(**sent, Tags=sent_tags)["WindowId"]
    ctx.on_cleanup(_remove_window(ssm, window_id))

    got = ssm.get_maintenance_window(WindowId=window_id)
    read_back = {key: got.get(key) for key in sent}
    assert read_back == sent, f"GetMaintenanceWindow returned {read_back!r}, created with {sent!r}"
    assert got.get("Enabled") is True, f"a new window reads Enabled={got.get('Enabled')!r}"

    tagged = ssm.list_tags_for_resource(ResourceType="MaintenanceWindow", ResourceId=window_id)
    listed_tags = sorted((t["Key"], t["Value"]) for t in tagged.get("TagList", []))
    expected_tags = sorted((t["Key"], t["Value"]) for t in sent_tags)
    assert listed_tags == expected_tags, (
        f"ListTagsForResource lists {listed_tags!r}, the window was created with {expected_tags!r}"
    )

    # The 2-day offset moves the first second-Sunday 02:00 after StartDate to the Tuesday after.
    expected = first_cron + dt.timedelta(days=2)
    assert "NextExecutionTime" in got, f"no NextExecutionTime in {sorted(got)!r}"
    next_run = _parse(got["NextExecutionTime"])
    assert next_run == expected, (
        f"NextExecutionTime {got['NextExecutionTime']!r}, expected {expected.isoformat()!r}"
    )
    local = next_run.astimezone(zone)
    assert (local.strftime("%A"), local.hour, local.minute) == ("Tuesday", 2, 0), (
        f"next run falls on {local.strftime('%A')} {local.hour:02d}:{local.minute:02d} {_ZONE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
