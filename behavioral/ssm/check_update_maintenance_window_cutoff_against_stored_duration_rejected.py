"""update-maintenance-window-cutoff-against-stored-duration-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-maintenance-window-cutoff-against-stored-duration-rejected"
GROUP = "validation"
SERVICES = ["ssm"]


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _timing(ssm, window_id: str) -> tuple:
    got = ssm.get_maintenance_window(WindowId=window_id)
    return got["Duration"], got["Cutoff"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateMaintenanceWindow that sends only Cutoff is checked against the stored Duration:
    a Cutoff equal to it is refused and nothing changes, while one hour less is accepted.
    """
    ssm = ctx.client("ssm")
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwcut-"),
        Schedule="cron(0 2 ? * SUN *)",
        Duration=3,
        Cutoff=1,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException")
    )
    assert window_id.startswith("mw-") and len(window_id) == 20, (
        f"CreateMaintenanceWindow returned an id of unexpected shape (length {len(window_id)})"
    )
    assert _timing(ssm, window_id) == (3, 1), f"created window reads {_timing(ssm, window_id)!r}"

    got = _refusal(lambda: ssm.update_maintenance_window(WindowId=window_id, Cutoff=3))
    assert got == ("ValidationException", "Cutoff was 3 but must be smaller than 2 (Duration  - 1 )"), (
        f"Cutoff 3 against a stored Duration of 3 gave {got!r}"
    )
    assert _timing(ssm, window_id) == (3, 1), (
        f"a refused update changed the window to {_timing(ssm, window_id)!r}"
    )

    updated = ssm.update_maintenance_window(WindowId=window_id, Cutoff=2)
    assert (updated["Duration"], updated["Cutoff"]) == (3, 2), (
        f"UpdateMaintenanceWindow echoed {(updated['Duration'], updated['Cutoff'])!r}"
    )
    assert _timing(ssm, window_id) == (3, 2), (
        f"GetMaintenanceWindow reads {_timing(ssm, window_id)!r} after the accepted update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
