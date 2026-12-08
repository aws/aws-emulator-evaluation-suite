"""accept-match-rejected-after-player-rejects-proposal."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "accept-match-rejected-after-player-rejects-proposal"
GROUP = "matchmaking"
SERVICES = ["gamelift"]

_TERMINAL = {"COMPLETED", "CANCELLED", "TIMED_OUT", "FAILED"}
_TAGS = [{"Key": "sim2real", "Value": "gamelift-reject-match"}]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _ticket(gl, ticket_id: str) -> dict:
    found = gl.describe_matchmaking(TicketIds=[ticket_id])["TicketList"]
    assert len(found) == 1, f"DescribeMatchmaking for {ticket_id!r} returned {found!r}"
    return found[0]


def _wait_status(ctx, gl, ticket_id: str, want: str) -> dict:
    """Poll the ticket until it reads ``want``; a terminal status other than ``want`` fails."""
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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A player's REJECT cancels their ticket, after which AcceptMatch on it is refused,
    while the partner who accepted goes back to searching and completes a new match.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_AcceptMatch.html
    """
    gl = ctx.client("gamelift")
    rule_set = ctx.unique_name("sim2real-behav-pair-rules-")
    config = ctx.unique_name("sim2real-behav-pair-cfg-")
    body = {
        "name": "pair",
        "ruleLanguageVersion": "1.0",
        "teams": [
            {"name": "east", "minPlayers": 1, "maxPlayers": 1},
            {"name": "west", "minPlayers": 1, "maxPlayers": 1},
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

    def start(label: str) -> tuple[str, str]:
        ticket_id = ctx.unique_name(f"sim2real-behav-{label}-ticket-")
        player_id = ctx.unique_name(f"{label}-player-")
        gl.start_matchmaking(TicketId=ticket_id, ConfigurationName=config,
                             Players=[{"PlayerId": player_id}])
        ctx.on_cleanup(lambda t=ticket_id: _stop_if_open(gl, t))
        return ticket_id, player_id

    keeper, keeper_player = start("keeper")
    leaver, leaver_player = start("leaver")
    for ticket_id in (keeper, leaver):
        _wait_status(ctx, gl, ticket_id, "REQUIRES_ACCEPTANCE")

    gl.accept_match(TicketId=keeper, PlayerIds=[keeper_player], AcceptanceType="ACCEPT")
    gl.accept_match(TicketId=leaver, PlayerIds=[leaver_player], AcceptanceType="REJECT")

    cancelled = _wait_status(ctx, gl, leaver, "CANCELLED")
    assert "EndTime" in cancelled, f"the cancelled ticket carries no EndTime: {cancelled!r}"
    _wait_status(ctx, gl, keeper, "SEARCHING")

    code, message = _refusal(lambda: gl.accept_match(
        TicketId=leaver, PlayerIds=[leaver_player], AcceptanceType="ACCEPT"))
    refusal = (code, message.replace(leaver, "<ticket>"))
    expected = (
        "InvalidRequestException",
        "Specified matchmaking ticket is not in status REQUIRES_ACCEPTANCE "
        "(ticket=<ticket>,status=CANCELLED)",
    )
    assert refusal == expected, (
        f"AcceptMatch on a cancelled ticket gave {refusal!r}, expected {expected!r}"
    )
    after = _ticket(gl, leaver)["Status"]
    assert after == "CANCELLED", f"the refused acceptance moved the ticket to {after!r}"

    # The same acceptance call succeeds for a ticket that is in a proposed match.
    newcomer, newcomer_player = start("newcomer")
    for ticket_id in (keeper, newcomer):
        _wait_status(ctx, gl, ticket_id, "REQUIRES_ACCEPTANCE")
    gl.accept_match(TicketId=newcomer, PlayerIds=[newcomer_player], AcceptanceType="ACCEPT")
    gl.accept_match(TicketId=keeper, PlayerIds=[keeper_player], AcceptanceType="ACCEPT")
    teams = {}
    for ticket_id, player_id in ((keeper, keeper_player), (newcomer, newcomer_player)):
        done = _wait_status(ctx, gl, ticket_id, "COMPLETED")
        assert [p["PlayerId"] for p in done["Players"]] == [player_id], (
            f"completed ticket {ticket_id!r} lists players {done['Players']!r}"
        )
        teams[player_id] = done["Players"][0].get("Team")
    assert sorted(teams.values()) == ["east", "west"], (
        f"the rematched players were seated on teams {teams!r}; one belongs on each team"
    )
    final = _ticket(gl, leaver)["Status"]
    assert final == "CANCELLED", f"the rejected ticket later read {final!r}, not CANCELLED"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
