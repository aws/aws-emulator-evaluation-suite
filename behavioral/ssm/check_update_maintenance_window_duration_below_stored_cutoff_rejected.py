"""update-maintenance-window-duration-below-stored-cutoff-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-maintenance-window-duration-below-stored-cutoff-rejected"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

# A weekly slot; the window is disabled right after creation so it never opens.
_SCHEDULE = "cron(0 4 ? * SUN *)"


def _code_and_message(call) -> tuple[str, str]:
    """The (Code, Message) pair ``call`` is refused with; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted when a refusal was expected: {answer!r}")


def _window_gone(ssm, window_id: str):
    """Delete the window; a window already removed is the only answer treated as done."""

    def undo() -> None:
        try:
            ssm.delete_maintenance_window(WindowId=window_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DoesNotExistException":
                raise

    return undo


def _settles(read, want, what: str, budget_s: float = 90.0) -> None:
    """Poll ``read()`` until it equals ``want``; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: reads {got!r}, expected {want!r}")
        time.sleep(2)


def _hours(ssm, window_id: str) -> tuple[int, int]:
    got = ssm.get_maintenance_window(WindowId=window_id)
    return got["Duration"], got["Cutoff"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update that sends only a shorter Duration is validated against the Cutoff already stored,
    so a Duration that leaves no room before that Cutoff is refused and the window keeps its hours.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateMaintenanceWindow.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-mw-hours-")

    created = ssm.create_maintenance_window(
        Name=name,
        Description="sim2real window whose hours are updated",
        Schedule=_SCHEDULE,
        Duration=4,
        Cutoff=2,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    window_id = created["WindowId"]
    ctx.on_cleanup(_window_gone(ssm, window_id))
    assert re.fullmatch(r"mw-[0-9a-f]{17}", window_id), (
        f"CreateMaintenanceWindow returned a WindowId of unexpected shape (length {len(window_id)})"
    )
    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)
    _settles(lambda: _hours(ssm, window_id), (4, 2), "the new window's (Duration, Cutoff)")

    # Duration 2 with the stored Cutoff 2 leaves no hour in which a task may start.
    got = _code_and_message(lambda: ssm.update_maintenance_window(WindowId=window_id, Duration=2))
    assert got == ("ValidationException", "Cutoff was 2 but must be smaller than 1 (Duration  - 1 )"), (
        f"a Duration of 2 against a stored Cutoff of 2 gave {got!r}"
    )
    _settles(lambda: _hours(ssm, window_id), (4, 2), "after the refused update, (Duration, Cutoff)")

    # The legal neighbour: one more hour than the stored Cutoff is accepted on its own.
    accepted = ssm.update_maintenance_window(WindowId=window_id, Duration=3)
    assert (accepted["Duration"], accepted["Cutoff"]) == (3, 2), (
        f"UpdateMaintenanceWindow answered Duration/Cutoff {accepted['Duration']!r}/{accepted['Cutoff']!r}"
    )
    _settles(lambda: _hours(ssm, window_id), (3, 2), "after Duration 3, (Duration, Cutoff)")

    # The refused Duration becomes legal once the same request also lowers the Cutoff.
    ssm.update_maintenance_window(WindowId=window_id, Duration=2, Cutoff=1)
    _settles(lambda: _hours(ssm, window_id), (2, 1), "after Duration 2 with Cutoff 1, (Duration, Cutoff)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
