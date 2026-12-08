"""accept-match-from-every-player-completes-proposed-match."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "accept-match-from-every-player-completes-proposed-match"
GROUP = "matchmaking"
SERVICES = ["gamelift"]

_TERMINAL = {"COMPLETED", "CANCELLED", "TIMED_OUT", "FAILED"}
_TAGS = [{"Key": "sim2real", "Value": "gamelift-accept-match"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ticket(gl, ticket_id: str) -> dict:
    found = gl.describe_matchmaking(TicketIds=[ticket_id])["TicketList"]
    assert len(found) == 1, f"DescribeMatchmaking for {ticket_id!r} returned {found!r}"
    return found[0]


def _wait_status(ctx, gl, ticket_id: str, want: str) -> dict:
    """Poll the ticket until it reads ``want``; a different terminal status fails at once."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (left if left is not None else 300.0) - 90.0)
    while True:
        ticket = _ticket(gl, ticket_id)
        status = ticket["Status"]
        if status == want:
            return ticket
        assert status not in _TERMINAL, (
            f"ticket {ticket_id!r} ended {status!r} while waiting for {want!r}: {ticket!r}"
        )
        assert time.monotonic() < deadline, (
            f"ticket {ticket_id!r} still {status!r}, never reached {want!r}"
        )
        time.sleep(2)


def _stop_if_open(gl, ticket_id: str) -> None:
    """Stop a ticket that has not reached a terminal status, so its configuration can go."""
    try:
        status = _ticket(gl, ticket_id)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    if status not in _TERMINAL:
        gl.stop_matchmaking(TicketId=ticket_id)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A match that requires acceptance waits until every player accepts; the last
    acceptance completes both tickets, each player seated on a different team.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_AcceptMatch.html
    """
    gl = ctx.client("gamelift")
    rule_set = ctx.unique_name("sim2real-behav-duel-rules-")
    config = ctx.unique_name("sim2real-behav-duel-cfg-")
    body = {
        "name": "duel",
        "ruleLanguageVersion": "1.0",
        "teams": [
            {"name": "north", "minPlayers": 1, "maxPlayers": 1},
            {"name": "south", "minPlayers": 1, "maxPlayers": 1},
        ],
    }
    gl.create_matchmaking_rule_set(Name=rule_set, RuleSetBody=json.dumps(body), Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: gl.delete_matchmaking_rule_set(Name=rule_set),
                             "NotFoundException"))

    gl.create_matchmaking_configuration(
        Name=config,
        RuleSetName=rule_set,
        RequestTimeoutSeconds=300,
        AcceptanceRequired=True,
        AcceptanceTimeoutSeconds=300,
        FlexMatchMode="STANDALONE",
        Tags=_TAGS,
    )
    ctx.on_cleanup(_teardown(lambda: gl.delete_matchmaking_configuration(Name=config),
                             "NotFoundException"))

    seats = {}
    for label in ("first", "second"):
        ticket_id = ctx.unique_name(f"sim2real-behav-{label}-ticket-")
        player_id = ctx.unique_name(f"{label}-player-")
        gl.start_matchmaking(TicketId=ticket_id, ConfigurationName=config,
                             Players=[{"PlayerId": player_id}])
        ctx.on_cleanup(lambda t=ticket_id: _stop_if_open(gl, t))
        seats[ticket_id] = player_id

    (first, first_player), (second, second_player) = seats.items()
    for ticket_id in seats:
        _wait_status(ctx, gl, ticket_id, "REQUIRES_ACCEPTANCE")

    answer = gl.accept_match(TicketId=first, PlayerIds=[first_player], AcceptanceType="ACCEPT")
    extra = sorted(k for k in answer if k != "ResponseMetadata")
    assert extra == [], f"AcceptMatch answered members {extra!r}; its documented output is empty"

    # The second player has not answered, so neither ticket can leave the proposed match.
    for ticket_id in seats:
        status = _ticket(gl, ticket_id)["Status"]
        assert status == "REQUIRES_ACCEPTANCE", (
            f"with one acceptance outstanding, ticket {ticket_id!r} read {status!r}"
        )

    gl.accept_match(TicketId=second, PlayerIds=[second_player], AcceptanceType="ACCEPT")

    teams = {}
    for ticket_id, player_id in seats.items():
        done = _wait_status(ctx, gl, ticket_id, "COMPLETED")
        players = done["Players"]
        assert [p["PlayerId"] for p in players] == [player_id], (
            f"completed ticket {ticket_id!r} lists players {players!r}, expected {player_id!r}"
        )
        teams[player_id] = players[0].get("Team")
        assert "EndTime" in done, f"completed ticket {ticket_id!r} carries no EndTime: {done!r}"
        assert done["ConfigurationName"] == config, (
            f"completed ticket {ticket_id!r} names configuration {done['ConfigurationName']!r}"
        )

    assert sorted(teams.values()) == ["north", "south"], (
        f"the matched players were seated on teams {teams!r}; one belongs on each rule-set team"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
