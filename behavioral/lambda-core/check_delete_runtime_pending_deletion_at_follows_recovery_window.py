"""delete-runtime-pending-deletion-at-follows-recovery-window."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-runtime-pending-deletion-at-follows-recovery-window"
GROUP = "runtimes"
SERVICES = ["lambda-core"]

# Host and service clocks differ a little; the window is days long.
_SLACK = timedelta(minutes=10)


def _schedule_runtime_deletion(core, name: str) -> None:
    """Schedule deletion of runtime ``name`` unless it is already gone or scheduled."""
    try:
        state = core.get_runtime(RuntimeName=name).get("State")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state in ("PENDING_DELETION", "DELETING"):
        return
    try:
        core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _instant(stamp: str) -> datetime:
    """An ISO 8601 UTC instant ending in Z, any number of fraction digits, as an aware datetime."""
    assert isinstance(stamp, str) and stamp.endswith("Z"), f"{stamp!r} is not a UTC instant"
    whole, _, fraction = stamp[:-1].partition(".")
    base = datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base + timedelta(microseconds=int((fraction + "000000")[:6]))


def _await_state(ctx, core, name: str, want: str) -> dict:
    """GetRuntime for ``name`` once its State is ``want``, polled within the time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 30.0))
    while True:
        got = core.get_runtime(RuntimeName=name)
        if got.get("State") == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime State stayed {got.get('State')!r}, never {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteRuntime schedules deletion rather than removing the runtime: GetRuntime reads it
    PENDING_DELETION with PendingDeletionAt RecoveryWindowInDays after the call, per runtime.
    """
    core = ctx.client("lambda-core")
    windows = {ctx.unique_name("sim2real-behav-rtdel-"): 7,
               ctx.unique_name("sim2real-behav-rtdel-"): 9}
    for name in windows:
        core.create_runtime(Name=name, Tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=name: _schedule_runtime_deletion(core, n))
        _await_state(ctx, core, name, "ACTIVE")

    for name, days in windows.items():
        before = datetime.now(timezone.utc)
        answer = core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=days)
        after = datetime.now(timezone.utc)
        body = {k: v for k, v in answer.items() if k != "ResponseMetadata"}
        assert body == {}, f"DeleteRuntime answered a body {body!r}, documented as empty"

        got = _await_state(ctx, core, name, "PENDING_DELETION")
        assert got.get("Name") == name, f"the scheduled runtime reads Name {got.get('Name')!r}"
        due = _instant(got.get("PendingDeletionAt"))
        low, high = before + timedelta(days=days) - _SLACK, after + timedelta(days=days) + _SLACK
        assert low <= due <= high, (
            f"RecoveryWindowInDays={days} gave PendingDeletionAt {got.get('PendingDeletionAt')!r}, "
            f"expected between {low.isoformat()} and {high.isoformat()}"
        )
        assert _instant(got["LastModified"]) >= _instant(got["Created"]), (
            f"LastModified {got['LastModified']!r} precedes Created {got['Created']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
