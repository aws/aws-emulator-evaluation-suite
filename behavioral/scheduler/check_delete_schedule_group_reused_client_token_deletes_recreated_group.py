"""delete-schedule-group-reused-client-token-deletes-recreated-group."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-group-reused-client-token-deletes-recreated-group"
GROUP = "idempotency"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) the refused ``call`` returns; raises when the call is accepted."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {accepted!r}")


def _state(scheduler, name):
    """The group's State, or None once GetScheduleGroup answers ResourceNotFoundException."""
    try:
        return scheduler.get_schedule_group(Name=name)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_gone(scheduler, name, budget_s: float = 180.0) -> None:
    """Poll until the group no longer exists; group deletion finishes in the background."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _state(scheduler, name)
        if state is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group still in state {state!r} after {budget_s}s")
        time.sleep(3)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a group is gone, a DeleteScheduleGroup replaying the first delete's client token
    answers not-found, and after a same-named group is recreated the replay deletes it.
    """
    scheduler = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-deltok-")
    token = uuid.uuid4().hex
    labels = [{"Key": "sim2real", "Value": CHECK}]
    not_found = ("ResourceNotFoundException", f"Schedule group {name} does not exist.")

    scheduler.create_schedule_group(Name=name, Tags=labels)
    ctx.on_cleanup(
        _teardown(lambda: scheduler.delete_schedule_group(Name=name), "ResourceNotFoundException")
    )
    scheduler.delete_schedule_group(Name=name, ClientToken=token)
    _until_gone(scheduler, name)

    replay_on_gone = _refusal(lambda: scheduler.delete_schedule_group(Name=name, ClientToken=token))
    assert replay_on_gone == not_found, (
        f"replaying the token on the deleted group gave {replay_on_gone!r}, expected {not_found!r}"
    )

    scheduler.create_schedule_group(Name=name, Tags=labels)
    assert _state(scheduler, name) == "ACTIVE", "the recreated group is not ACTIVE"

    scheduler.delete_schedule_group(Name=name, ClientToken=token)
    _until_gone(scheduler, name)
    read = _refusal(lambda: scheduler.get_schedule_group(Name=name))
    assert read == not_found, f"after the replayed delete the group read gave {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
