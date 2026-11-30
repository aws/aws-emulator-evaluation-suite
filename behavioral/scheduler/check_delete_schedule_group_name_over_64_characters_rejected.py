"""delete-schedule-group-name-over-64-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-group-name-over-64-characters-rejected"
GROUP = "group-name-limits"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected but the call returned {result!r}")


def _gone(sched, name):
    """Poll GetScheduleGroup until the group is not found; its deletion finishes asynchronously."""
    delay = 1.0
    for _ in range(10):
        try:
            state = sched.get_schedule_group(Name=name)["State"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError(f"the deleted group was still readable, last state {state!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteScheduleGroup refuses a 65-character name with a ValidationException and deletes
    nothing, while the same call naming an existing 64-character group removes it.
    """
    sched = ctx.client("scheduler")

    seed = ctx.unique_name("sim2real-sgdel-")
    name = (seed + "-" + "k" * 64)[:64]
    sched.create_schedule_group(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: sched.delete_schedule_group(Name=name), "ResourceNotFoundException"
    ))

    longer = name + "k"
    got = _answer(lambda: sched.delete_schedule_group(Name=longer))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{longer}' at 'name' failed to satisfy "
        "constraint: Member must have length less than or equal to 64",
    )
    assert got == want, f"deleting by a 65-character name was answered {got!r}, not {want!r}"

    state = sched.get_schedule_group(Name=name)["State"]
    assert state == "ACTIVE", f"the 64-character group is {state!r} after the refused delete"

    sched.delete_schedule_group(Name=name)
    got = _gone(sched, name)
    want = ("ResourceNotFoundException", f"Schedule group {name} does not exist.")
    assert got == want, f"reading the deleted 64-character group gave {got!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
