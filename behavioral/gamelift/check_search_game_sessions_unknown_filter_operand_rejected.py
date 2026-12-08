"""search-game-sessions-unknown-filter-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-game-sessions-unknown-filter-operand-rejected"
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SearchGameSessions on the check's own fleet refuses a filter expression whose operand is not a
    game session attribute, while the same comparison on maximumSessions is accepted.
    """
    gl = ctx.client("gamelift")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    site = ctx.unique_name("custom-sim2real-gssearch-")
    gl.create_location(LocationName=site, Tags=marker)
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=site), "NotFoundException"))

    fleet = gl.create_fleet(
        Name=ctx.unique_name("sim2real-gssearch-fleet-"),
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

    # Legal neighbour first: a documented operand with the same comparator and value.
    ok = gl.search_game_sessions(FleetId=fleet_id, FilterExpression="maximumSessions = 8")
    assert ok["GameSessions"] == [], f"documented operand: listed {ok['GameSessions']!r}"

    expression = "playerLimit = 8"
    got = _refusal(lambda: gl.search_game_sessions(FleetId=fleet_id, FilterExpression=expression))
    code, message = got
    assert code == "InvalidRequestException", f"unknown operand: code {code!r}"
    assert (
        message.startswith("Invalid Filter Expression: ")
        and message.endswith("Error is Invalid operand playerLimit")
        and expression in message
    ), f"unknown operand: message {message!r} does not name the expression and operand"

    sort = gl.search_game_sessions(
        FleetId=fleet_id, Location=site, SortExpression="maximumSessions DESC"
    )
    assert sort["GameSessions"] == [], f"sorted search listed {sort['GameSessions']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
