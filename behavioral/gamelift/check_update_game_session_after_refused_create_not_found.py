"""update-game-session-after-refused-create-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-game-session-after-refused-create-not-found"
GROUP = "game-sessions"
SERVICES = ["gamelift"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _fleet_gone(gl, fleet_id: str, budget_s: float) -> None:
    """Delete the fleet, then poll its attributes until GameLift no longer lists it."""
    gl.delete_fleet(FleetId=fleet_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if not gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"]:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the fleet was still listed when its deletion wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGameSession on the ARN a refused CreateGameSession's idempotency token would name answers
    NotFoundException, and repeating that create with the same token is refused the same way.
    """
    gl = ctx.client("gamelift")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    site = ctx.unique_name("custom-sim2real-gsupd-")
    gl.create_location(LocationName=site, Tags=marker)
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=site), "NotFoundException"))

    fleet = gl.create_fleet(
        Name=ctx.unique_name("sim2real-gsupd-fleet-"),
        ComputeType="ANYWHERE",
        Locations=[{"Location": site}],
        Tags=marker,
    )["FleetAttributes"]
    fleet_id = fleet["FleetId"]
    assert fleet_id.startswith("fleet-") and len(fleet_id) > 6, f"FleetId shape: {fleet_id!r}"
    budget = max(30.0, min(180.0, ctx.time_left() / 3))
    ctx.on_cleanup(
        _teardown(lambda fid=fleet_id: _fleet_gone(gl, fid, budget), "NotFoundException")
    )

    deadline = time.monotonic() + max(20.0, min(120.0, ctx.time_left() / 4))
    status = fleet["Status"]
    while status != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError(f"the Anywhere fleet never reached ACTIVE; last status {status!r}")
        time.sleep(2)
        status = gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"][0]["Status"]

    token = ctx.unique_name("gsu-")

    def create():
        return gl.create_game_session(
            FleetId=fleet_id, Location=site, MaximumPlayerSessionCount=3, IdempotencyToken=token
        )

    want_refused = (
        "FleetCapacityExceededException",
        "Unable to reserve a process(No active and available server processes found on the fleet)",
    )
    first = _refusal(create)
    assert first == want_refused, f"first create: expected {want_refused!r}, got {first!r}"

    session_arn = f"arn:aws:gamelift:{ctx.region}::gamesession/{fleet_id}/{site}/{token}"
    got = _refusal(
        lambda: gl.update_game_session(
            GameSessionId=session_arn, MaximumPlayerSessionCount=6, ProtectionPolicy="FullProtection"
        )
    )
    code, message = got
    assert code == "NotFoundException", f"updating the never-created session: code {code!r}"
    assert (
        message.startswith("GameSession ")
        and message.endswith(" does not exist")
        and session_arn in message
    ), (
        f"updating the never-created session: message {message!r} does not name it as absent"
    )

    # The token reserved nothing: the same request is refused again rather than returning a session.
    second = _refusal(create)
    assert second == want_refused, f"repeated create: expected {want_refused!r}, got {second!r}"
    listed = gl.describe_game_sessions(FleetId=fleet_id, Location=site)["GameSessions"]
    assert listed == [], f"the fleet lists {len(listed)} game session(s) after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
