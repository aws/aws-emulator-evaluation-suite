"""create-runtime-taken-name-rejected-while-active-and-pending-deletion."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-runtime-taken-name-rejected-while-active-and-pending-deletion"
GROUP = "runtimes"
SERVICES = ["lambda-core"]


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
    """CreateRuntime refuses a name an existing runtime holds, ACTIVE or PENDING_DELETION, and the
    holder keeps its own description; the same request under a fresh name succeeds.
    """
    core = ctx.client("lambda-core")
    taken = ctx.unique_name("sim2real-behav-rtdup-")
    fresh = ctx.unique_name("sim2real-behav-rtdup-")
    original = f"first holder of {taken}"

    core.create_runtime(Name=taken, Description=original, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _schedule_runtime_deletion(core, taken))
    _await_state(ctx, core, taken, "ACTIVE")

    code, message = _error(lambda: core.create_runtime(
        Name=taken, Description="second request", Tags={"sim2real": CHECK}))
    assert code == "ResourceConflictException", f"a taken name was refused with {code!r}: {message!r}"
    assert message == "Runtime already exists", f"taken-name refusal message was {message!r}"
    held = core.get_runtime(RuntimeName=taken)
    assert held.get("Description") == original and held.get("State") == "ACTIVE", (
        f"after the refused create the holder reads {held.get('State')!r} {held.get('Description')!r}"
    )

    core.delete_runtime(RuntimeName=taken, RecoveryWindowInDays=7)
    _await_state(ctx, core, taken, "PENDING_DELETION")
    code, message = _error(lambda: core.create_runtime(
        Name=taken, Description="second request", Tags={"sim2real": CHECK}))
    assert code == "ResourceConflictException", (
        f"a name held by a runtime pending deletion was refused with {code!r}: {message!r}"
    )
    assert message == "Runtime already exists", f"pending-deletion refusal message was {message!r}"
    pending = core.get_runtime(RuntimeName=taken)
    assert pending.get("Description") == original and pending.get("State") == "PENDING_DELETION", (
        f"after the second refusal the holder reads {pending.get('State')!r} "
        f"{pending.get('Description')!r}"
    )

    made = core.create_runtime(Name=fresh, Description="second request", Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _schedule_runtime_deletion(core, fresh))
    assert made.get("Name") == fresh, f"the fresh-name create returned Name {made.get('Name')!r}"
    assert _await_state(ctx, core, fresh, "ACTIVE").get("Description") == "second request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
