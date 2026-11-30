"""delete-schedule-group-name-with-illegal-character-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schedule-group-name-with-illegal-character-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_NAME_RULE = "[0-9a-zA-Z-_.]+"


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """``(code, message)`` of the refusal; an accepted call fails the check instead."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused but returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteScheduleGroup refuses a name outside [0-9a-zA-Z-_.] and leaves the group ACTIVE, while
    the legal name, which itself uses '_' and '.', deletes the group until it reads as not found."""
    sch = ctx.client("scheduler")
    legal = ctx.unique_name("sim2real-dsg_v1.") + "_x.y"
    sch.create_schedule_group(Name=legal, Tags=[{"Key": "sim2real", "Value": "delete-group-name"}])
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=legal), "ResourceNotFoundException"))

    illegal = legal + "@"
    got = _refusal(lambda: sch.delete_schedule_group(Name=illegal))
    want = ("ValidationException",
            f"1 validation error detected: Value '{illegal}' at 'name' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_NAME_RULE}")
    assert got == want, f"deleting the group named {illegal!r} was answered {got!r}, expected {want!r}"

    still = sch.get_schedule_group(Name=legal)
    assert (still["Name"], still["State"]) == (legal, "ACTIVE"), (
        f"after the refused delete the group reads {still['Name']!r} in state {still['State']!r}, "
        "expected it unchanged and ACTIVE"
    )

    sch.delete_schedule_group(Name=legal)
    # Deletion is asynchronous: the group may read DELETING before it is gone.
    gone = None
    for attempt in range(10):
        try:
            sch.get_schedule_group(Name=legal)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        time.sleep(min(2 ** attempt, 15))
    assert gone == ("ResourceNotFoundException", f"Schedule group {legal} does not exist."), (
        f"after deleting {legal!r} by its legal name GetScheduleGroup answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
