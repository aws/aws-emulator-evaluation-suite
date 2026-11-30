"""describe-maintenance-windows-item-agrees-with-get-after-update."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-maintenance-windows-item-agrees-with-get-after-update"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

# Every field the summary item shares with the full window record.
_SHARED = (
    "WindowId", "Name", "Description", "Enabled", "Duration", "Cutoff", "Schedule",
    "ScheduleTimezone", "ScheduleOffset", "StartDate", "EndDate", "NextExecutionTime",
)


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DoesNotExistException":
            raise


def _listed(ssm, name: str) -> list[dict]:
    """Every DescribeMaintenanceWindows item filtered to one window name, across all pages."""
    found: list[dict] = []
    kwargs = {"Filters": [{"Key": "Name", "Values": [name]}]}
    while True:
        page = ssm.describe_maintenance_windows(**kwargs)
        found.extend(page["WindowIdentities"])
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _wait_listed(ssm, name: str, want: dict, budget_s: float) -> dict:
    """Poll the filtered listing until its one item carries every value in ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        items = _listed(ssm, name)
        if len(items) == 1 and all(items[0].get(k) == v for k, v in want.items()):
            return items[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"listing for {name!r} never showed {want!r}; last {items!r}")
        time.sleep(1.0)


def _instant(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _compare(item: dict, full: dict, stage: str) -> None:
    for field in _SHARED:
        assert item.get(field) == full.get(field), (
            f"{stage}: DescribeMaintenanceWindows {field}={item.get(field)!r} but "
            f"GetMaintenanceWindow {field}={full.get(field)!r}"
        )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A window's DescribeMaintenanceWindows item and its GetMaintenanceWindow record agree on every
    shared field, both at creation and after an update changes schedule, state and size; once
    disabled, the window is listed under an Enabled=false filter and not under Enabled=true.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindows.html
    """
    ssm = ctx.client("ssm")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 4))

    now = datetime.now(timezone.utc).replace(microsecond=0)
    start = (now + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = (now + timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    name = ctx.unique_name("sim2real-mw-rel-")

    window_id = ssm.create_maintenance_window(
        Name=name,
        Description="window compared across reads",
        StartDate=start,
        EndDate=end,
        Schedule="cron(30 4 ? * TUE#2 *)",
        ScheduleTimezone="America/Los_Angeles",
        ScheduleOffset=2,
        Duration=4,
        Cutoff=1,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(lambda wid=window_id: _gone_ok(lambda: ssm.delete_maintenance_window(WindowId=wid)))

    full = ssm.get_maintenance_window(WindowId=window_id)
    expected = {
        "WindowId": window_id, "Name": name, "Enabled": True, "Duration": 4, "Cutoff": 1,
        "Schedule": "cron(30 4 ? * TUE#2 *)", "ScheduleTimezone": "America/Los_Angeles",
        "ScheduleOffset": 2,
    }
    for field, value in expected.items():
        assert full.get(field) == value, f"GetMaintenanceWindow {field}={full.get(field)!r}, sent {value!r}"
    assert _instant(full["StartDate"]) == _instant(start), (
        f"StartDate read back as {full['StartDate']!r}, sent {start!r}"
    )
    assert _instant(full["EndDate"]) == _instant(end), f"EndDate read back as {full['EndDate']!r}, sent {end!r}"
    nxt = _instant(full["NextExecutionTime"])
    assert _instant(start) <= nxt <= _instant(end), (
        f"NextExecutionTime {full['NextExecutionTime']!r} lies outside the window's active range {start}..{end}"
    )

    item = _wait_listed(ssm, name, {"WindowId": window_id}, budget)
    _compare(item, full, "after create")

    ssm.update_maintenance_window(
        WindowId=window_id,
        Description="window after its update",
        Schedule="cron(15 22 ? * FRI#3 *)",
        ScheduleOffset=5,
        Duration=6,
        Cutoff=3,
        Enabled=False,
    )
    updated = ssm.get_maintenance_window(WindowId=window_id)
    changed = {
        "Description": "window after its update", "Schedule": "cron(15 22 ? * FRI#3 *)",
        "ScheduleOffset": 5, "Duration": 6, "Cutoff": 3, "Enabled": False,
    }
    for field, value in changed.items():
        assert updated.get(field) == value, (
            f"after UpdateMaintenanceWindow, GetMaintenanceWindow {field}={updated.get(field)!r}, sent {value!r}"
        )
    assert updated["Name"] == name and updated["ScheduleTimezone"] == "America/Los_Angeles", (
        f"fields the update left out changed: Name={updated['Name']!r}, "
        f"ScheduleTimezone={updated.get('ScheduleTimezone')!r}"
    )

    item = _wait_listed(ssm, name, changed, budget)
    _compare(item, updated, "after update")

    by_state = {
        state: ssm.describe_maintenance_windows(
            Filters=[{"Key": "Name", "Values": [name]}, {"Key": "Enabled", "Values": [state]}]
        )["WindowIdentities"]
        for state in ("false", "true")
    }
    assert [w["WindowId"] for w in by_state["false"]] == [window_id], (
        f"Enabled=false filter should list exactly the disabled window; got {len(by_state['false'])} item(s)"
    )
    assert by_state["true"] == [], (
        f"Enabled=true filter still lists the disabled window: {len(by_state['true'])} item(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
