"""delete-runtime-recovery-window-above-maximum-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-runtime-recovery-window-above-maximum-rejected"
GROUP = "runtimes"
SERVICES = ["lambda-core"]

# Allowance for the host clock against the service clock over a 30-day window.
_SKEW = timedelta(minutes=10)


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _as_utc(text) -> datetime:
    """Parse an ISO 8601 instant in UTC (trailing Z, optional fraction) to an aware datetime."""
    assert isinstance(text, str) and text.endswith("Z"), f"{text!r} is not a UTC instant"
    head, _, frac = text[:-1].partition(".")
    micros = int((frac + "000000")[:6]) if frac else 0
    return datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(
        tzinfo=timezone.utc, microsecond=micros)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRuntime refuses RecoveryWindowInDays 31, one past the 7-30 day range, and leaves the
    runtime ACTIVE; the same call with 30, the range's top, schedules its deletion.
    """
    core = ctx.client("lambda-core")
    name = ctx.unique_name("sim2real-behav-rtwin-")
    core.create_runtime(Name=name, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _schedule_runtime_deletion(core, name))
    _await_state(ctx, core, name, "ACTIVE")

    code, message = _error(lambda: core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=31))
    assert code == "ValidationException", f"window 31 was refused with {code!r}: {message!r}"
    want = (
        "1 validation error detected: Value '31' at 'recoveryWindowInDays' failed to satisfy "
        "constraint: Member must have value less than or equal to 30"
    )
    assert message == want, f"window 31 refusal message was {message!r}"

    still = core.get_runtime(RuntimeName=name)
    assert still.get("State") == "ACTIVE", (
        f"after the refused delete the runtime reads State {still.get('State')!r}"
    )
    assert "PendingDeletionAt" not in still, (
        f"after the refused delete the runtime carries PendingDeletionAt {still!r}"
    )

    issued = datetime.now(timezone.utc)
    core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=30)
    returned = datetime.now(timezone.utc)
    scheduled = _await_state(ctx, core, name, "PENDING_DELETION")
    due = _as_utc(scheduled.get("PendingDeletionAt"))
    low = issued + timedelta(days=30) - _SKEW
    high = returned + timedelta(days=30) + _SKEW
    assert low <= due <= high, (
        f"window 30 scheduled PendingDeletionAt {due.isoformat()}, not 30 days after the call "
        f"({low.isoformat()} .. {high.isoformat()})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
