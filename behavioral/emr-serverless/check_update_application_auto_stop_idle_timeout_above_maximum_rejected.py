"""update-application-auto-stop-idle-timeout-above-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-auto-stop-idle-timeout-above-maximum-rejected"
GROUP = "validation"
SERVICES = ["emr-serverless"]

_RELEASE = "emr-7.13.0"
_MAX_IDLE_MINUTES = 10080


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but succeeded: {got!r}")


def _drop(emrs, app_id: str) -> None:
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settled(emrs, app_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        app = emrs.get_application(applicationId=app_id)["application"]
        if app["state"] != "CREATING":
            return app
        if time.monotonic() > deadline:
            raise AssertionError(f"application still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _idle(app: dict) -> object:
    return app.get("autoStopConfiguration", {}).get("idleTimeoutMinutes")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An auto-stop idle timeout of 10080 minutes is accepted and one minute more is refused with
    ValidationException, leaving the stored timeout at the accepted value.
    """
    emrs = ctx.client("emr-serverless")
    left = ctx.time_left()
    left = 600.0 if left is None else left

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-idlemax-"),
        releaseLabel=_RELEASE,
        type="SPARK",
        clientToken=ctx.unique_name("sim2real-create-"),
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 15},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda a=app_id: _drop(emrs, a))
    assert isinstance(app_id, str) and app_id.isalnum() and app_id == app_id.lower(), (
        f"applicationId {app_id!r} is not the documented [0-9a-z]+ form"
    )
    base = _settled(emrs, app_id, max(30.0, min(180.0, left - 120.0)))
    assert base["state"] == "CREATED", f"new application settled in {base['state']!r}, not CREATED"

    def update(minutes: int):
        return lambda: emrs.update_application(
            applicationId=app_id,
            clientToken=ctx.unique_name("sim2real-upd-"),
            autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": minutes},
        )

    at_limit = update(_MAX_IDLE_MINUTES)()["application"]
    assert _idle(at_limit) == _MAX_IDLE_MINUTES, (
        f"the update at the limit answered idle timeout {_idle(at_limit)!r}, "
        f"expected {_MAX_IDLE_MINUTES}"
    )
    stored = emrs.get_application(applicationId=app_id)["application"]
    assert _idle(stored) == _MAX_IDLE_MINUTES, (
        f"GetApplication after the update at the limit reads {_idle(stored)!r}"
    )

    over = _MAX_IDLE_MINUTES + 1
    got = _refusal(update(over))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'autoStopConfiguration.idleTimeoutMinutes' "
        f"failed to satisfy constraint: Member must have value less than or equal to {_MAX_IDLE_MINUTES}",
    ), f"an idle timeout of {over} minutes gave {got!r}"

    after = emrs.get_application(applicationId=app_id)["application"]
    assert _idle(after) == _MAX_IDLE_MINUTES, (
        f"the refused update changed the stored idle timeout to {_idle(after)!r}"
    )
    assert after["updatedAt"] == stored["updatedAt"], (
        f"the refused update advanced updatedAt from {stored['updatedAt']!r} to {after['updatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
