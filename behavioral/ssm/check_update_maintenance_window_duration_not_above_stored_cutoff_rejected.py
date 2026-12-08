"""update-maintenance-window-duration-not-above-stored-cutoff-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-maintenance-window-duration-not-above-stored-cutoff-rejected"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
#: AWS states the bound as Duration - 1 hours and Cutoff must stay at or under it.
_TOO_SHORT = "Cutoff was {cutoff} but must be smaller than {bound} (Duration  - 1 )"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refused call; an unexpected success raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Duration-only UpdateMaintenanceWindow is checked against the stored Cutoff: a Duration
    not above it is refused and the window is unchanged; once Cutoff is lowered the same call works.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateMaintenanceWindow.html
    """
    ssm = ctx.client("ssm")
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwspan-"), Schedule="cron(0 3 ? * SUN *)",
        Duration=4, Cutoff=2, AllowUnassociatedTargets=False, Tags=_MARK)["WindowId"]
    assert re.fullmatch(r"mw-[0-9a-f]{17}", window_id), f"window id has an unexpected shape: {window_id!r}"
    ctx.on_cleanup(_teardown(lambda w=window_id: ssm.delete_maintenance_window(WindowId=w),
                             "DoesNotExistException"))

    def _span() -> tuple:
        got = ssm.get_maintenance_window(WindowId=window_id)
        return got["Duration"], got["Cutoff"]

    # Legal neighbour: a Duration one hour above the stored Cutoff is accepted.
    shrunk = ssm.update_maintenance_window(WindowId=window_id, Duration=3)
    assert (shrunk["Duration"], shrunk["Cutoff"]) == (3, 2), (
        f"Duration 3 over a stored Cutoff of 2 answered {(shrunk['Duration'], shrunk['Cutoff'])!r}")
    assert _span() == (3, 2), f"after the accepted update the window reads {_span()!r}, expected (3, 2)"

    refused = _refusal(lambda: ssm.update_maintenance_window(WindowId=window_id, Duration=2))
    assert refused == ("ValidationException", _TOO_SHORT.format(cutoff=2, bound=1)), (
        f"Duration 2 over a stored Cutoff of 2 answered {refused!r}")
    assert _span() == (3, 2), f"the refused update left the window at {_span()!r}, expected (3, 2)"

    lowered = ssm.update_maintenance_window(WindowId=window_id, Cutoff=1)
    assert (lowered["Duration"], lowered["Cutoff"]) == (3, 1), (
        f"lowering Cutoff to 1 answered {(lowered['Duration'], lowered['Cutoff'])!r}")
    again = ssm.update_maintenance_window(WindowId=window_id, Duration=2)
    assert (again["Duration"], again["Cutoff"]) == (2, 1), (
        f"the same Duration 2 update after lowering Cutoff answered {(again['Duration'], again['Cutoff'])!r}")
    assert _span() == (2, 1), f"the window finally reads {_span()!r}, expected (2, 1)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
