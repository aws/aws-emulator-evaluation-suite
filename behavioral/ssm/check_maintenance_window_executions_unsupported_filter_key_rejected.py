"""maintenance-window-executions-unsupported-filter-key-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-executions-unsupported-filter-key-rejected"
GROUP = "validation"
SERVICES = ["ssm"]

_WINDOW_ID = re.compile(r"mw-[0-9a-f]{17}")
_RUN_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

# A start-time key DescribeAutomationExecutions accepts, but not a window execution filter key.
_OTHER_KEY = "StartTimeAfter"


def _one_run_at(now: datetime) -> str:
    """A one-time schedule on the minute boundary at least 60 s after ``now``, in UTC."""
    moment = now.replace(second=0, microsecond=0) + timedelta(minutes=2)
    return f"at({moment.strftime('%Y-%m-%dT%H:%M:%S')})"


def _undo(fn, *gone: str):
    """Run ``fn``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {got!r}")


def _listed(ssm, window_id: str, value: str) -> list[str]:
    """Execution ids of ``window_id`` kept by ExecutedAfter ``value``, over every page."""
    ids: list[str] = []
    token = None
    for _ in range(25):
        kwargs = {
            "WindowId": window_id,
            "Filters": [{"Key": "ExecutedAfter", "Values": [value]}],
        }
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_maintenance_window_executions(**kwargs)
        ids.extend(e["WindowExecutionId"] for e in page["WindowExecutions"])
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError(f"execution listing still paging after 25 pages: {len(ids)} ids")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A filter key other than ExecutedBefore and ExecutedAfter is refused, while the same instant
    under ExecutedAfter lists the window's run.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindowExecutions.html
    """
    ssm = ctx.client("ssm")
    start = datetime.now(timezone.utc) - timedelta(seconds=5)
    legal = start.strftime("%Y-%m-%dT%H:%M:%SZ")

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwbadkey-"),
        Description="sim2real execution filter key",
        Schedule=_one_run_at(datetime.now(timezone.utc)),
        ScheduleTimezone="Etc/UTC",
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _undo(lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException")
    )
    assert _WINDOW_ID.fullmatch(window_id), f"window id of length {len(window_id)} is not mw-<17 hex>"

    left = ctx.time_left()
    budget = 240.0 if left is None else max(60.0, left - 60.0)
    deadline = time.monotonic() + budget
    while not (ids := _listed(ssm, window_id, legal)):
        if time.monotonic() > deadline:
            raise AssertionError(f"no run of the window listed under ExecutedAfter in {budget:.0f}s")
        time.sleep(2)
    assert all(_RUN_ID.fullmatch(i) for i in ids), f"{len(ids)} listed execution id(s), not all UUIDs"

    got = _refusal(
        lambda: ssm.describe_maintenance_window_executions(
            WindowId=window_id, Filters=[{"Key": _OTHER_KEY, "Values": [legal]}]
        )
    )
    assert got == (
        "ValidationException",
        f"{_OTHER_KEY} is an invalid Window Execution filter key.",
    ), f"filter key {_OTHER_KEY!r} gave {got!r}"

    again = _listed(ssm, window_id, legal)
    assert set(ids) <= set(again), (
        f"after the refusal the ISO filter lists {len(again)} run(s), missing an earlier one"
    )
    one = ssm.get_maintenance_window_execution(WindowExecutionId=ids[0])
    assert one["TaskIds"] == [], f"a window with no tasks lists task runs {one['TaskIds']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
