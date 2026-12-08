"""terminate-game-session-after-refused-create-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-game-session-after-refused-create-not-found"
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
    """A CreateGameSession refused for lack of a server process leaves no session behind: terminating
    the ARN its idempotency token would name answers NotFoundException, and no read finds it.
    """
    gl = ctx.client("gamelift")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    site = ctx.unique_name("custom-sim2real-gsterm-")
    gl.create_location(LocationName=site, Tags=marker)
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=site), "NotFoundException"))

    fleet = gl.create_fleet(
        Name=ctx.unique_name("sim2real-gsterm-fleet-"),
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

    token = ctx.unique_name("gst-")
    refused = _refusal(
        lambda: gl.create_game_session(
            FleetId=fleet_id, Location=site, MaximumPlayerSessionCount=2, IdempotencyToken=token
        )
    )
    want_refused = (
        "FleetCapacityExceededException",
        "Unable to reserve a process(No active and available server processes found on the fleet)",
    )
    assert refused == want_refused, f"create on a fleet with no process: expected {want_refused!r}, got {refused!r}"

    session_arn = f"arn:aws:gamelift:{ctx.region}::gamesession/{fleet_id}/{site}/{token}"
    got = _refusal(
        lambda: gl.terminate_game_session(GameSessionId=session_arn, TerminationMode="FORCE_TERMINATE")
    )
    for what, (code, message) in (
        ("terminating", got),
        ("reading", _refusal(lambda: gl.describe_game_sessions(GameSessionId=session_arn))),
    ):
        assert code == "NotFoundException", f"{what} the never-created session: code {code!r}"
        assert (
            message.startswith("GameSession ")
            and message.endswith(" does not exist")
            and session_arn in message
        ), f"{what} the never-created session: message {message!r} does not name it as absent"
    listed = gl.describe_game_sessions(FleetId=fleet_id)["GameSessions"]
    assert listed == [], f"the fleet lists {len(listed)} game session(s) after the refused create"
    attrs = gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"][0]
    assert attrs["Status"] == "ACTIVE", f"fleet status after the refusals: {attrs['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
