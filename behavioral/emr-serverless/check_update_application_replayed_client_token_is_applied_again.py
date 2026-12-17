"""update-application-replayed-client-token-is-applied-again."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-replayed-client-token-is-applied-again"
GROUP = "idempotency"
SERVICES = ["emr-serverless"]

_RELEASE = "emr-7.13.0"


def _drop(emrs, app_id: str) -> None:
    """Delete the never-started application; a missing one is already gone."""
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settled(emrs, app_id: str, budget_s: float) -> dict:
    """The application once it leaves CREATING, or a raise naming the last state."""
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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApplication applies every request it accepts: replaying a client token after another
    update re-applies the replayed parameters, and the stored configuration is the last request's.
    """
    emrs = ctx.client("emr-serverless")
    left = ctx.time_left()
    left = 600.0 if left is None else left

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-tokreplay-"),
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
    assert _idle(base) == 15, f"created idle timeout reads {_idle(base)!r}, expected 15"

    def update(token: str, minutes: int) -> dict:
        return emrs.update_application(
            applicationId=app_id,
            clientToken=token,
            autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": minutes},
        )["application"]

    replayed = ctx.unique_name("sim2real-upd-a-")
    first = update(replayed, 20)
    assert _idle(first) == 20, f"first update answered idle timeout {_idle(first)!r}, expected 20"

    second = update(ctx.unique_name("sim2real-upd-b-"), 25)
    assert _idle(second) == 25, f"second update answered {_idle(second)!r}, expected 25"
    after_second = emrs.get_application(applicationId=app_id)["application"]
    assert _idle(after_second) == 25, (
        f"GetApplication after the second update reads {_idle(after_second)!r}, expected 25"
    )

    again = update(replayed, 20)
    assert _idle(again) == 20, (
        f"replaying the first token answered idle timeout {_idle(again)!r}; expected the replayed "
        f"request's 20 to be applied again"
    )
    after_replay = emrs.get_application(applicationId=app_id)["application"]
    assert _idle(after_replay) == 20, (
        f"GetApplication after the replay reads {_idle(after_replay)!r}, expected 20"
    )
    assert after_replay["updatedAt"] > after_second["updatedAt"], (
        f"updatedAt did not advance on the replay: {after_second['updatedAt']!r} then "
        f"{after_replay['updatedAt']!r}"
    )

    changed = update(replayed, 30)
    assert _idle(changed) == 30, (
        f"the first token with changed parameters answered {_idle(changed)!r}, expected 30"
    )
    final = emrs.get_application(applicationId=app_id)["application"]
    assert _idle(final) == 30, f"final GetApplication reads {_idle(final)!r}, expected 30"
    assert final["state"] == "CREATED", f"updates moved the application to {final['state']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
