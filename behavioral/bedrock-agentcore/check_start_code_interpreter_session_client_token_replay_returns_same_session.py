"""start-code-interpreter-session-client-token-replay-returns-same-session."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-code-interpreter-session-client-token-replay-returns-same-session"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.codeinterpreter.v1"


def _stop(agc, session_id: str) -> None:
    """Stop the session unless it is already terminated; an unknown session counts as stopped."""
    try:
        status = agc.get_code_interpreter_session(
            codeInterpreterIdentifier=_TOOL, sessionId=session_id)["status"]
        if status != "TERMINATED":
            agc.stop_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _own_sessions(agc, wanted: set[str]) -> dict[str, dict]:
    """READY summaries whose sessionId is in ``wanted``, across every page."""
    req = {"codeInterpreterIdentifier": _TOOL, "status": "READY", "maxResults": 100}
    found: dict[str, dict] = {}
    for _ in range(20):
        page = agc.list_code_interpreter_sessions(**req)
        for item in page["items"]:
            if item["sessionId"] in wanted:
                found[item["sessionId"]] = item
        if not page.get("nextToken"):
            return found
        req["nextToken"] = page["nextToken"]
    raise AssertionError("the READY session listing ran past 20 pages")


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Repeating StartCodeInterpreterSession with the same clientToken returns the session the first
    call created rather than a second one, while a fresh token starts a distinct session.
    """
    agc = ctx.client("bedrock-agentcore")
    name = ctx.unique_name("sim2real-ci-token-")
    token = str(uuid.uuid4())

    first = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, name=name, sessionTimeoutSeconds=900, clientToken=token)
    first_id = first["sessionId"]
    ctx.on_cleanup(lambda sid=first_id: _stop(agc, sid))

    again = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, name=name, sessionTimeoutSeconds=900, clientToken=token)
    ctx.on_cleanup(lambda sid=again["sessionId"]: _stop(agc, sid))
    assert again["sessionId"] == first_id, (
        f"the replayed request returned a different sessionId ({len(again['sessionId'])} chars) "
        "instead of the session the first call created"
    )
    assert again["createdAt"] == first["createdAt"], (
        f"the replay reports createdAt {again['createdAt']!r}, the original {first['createdAt']!r}"
    )

    other = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, name=name, sessionTimeoutSeconds=900,
        clientToken=str(uuid.uuid4()))
    other_id = other["sessionId"]
    ctx.on_cleanup(lambda sid=other_id: _stop(agc, sid))
    assert other_id != first_id, "a request with a new clientToken returned the existing session"

    both = {first_id, other_id}
    listed = _until(lambda: _own_sessions(agc, both), lambda f: set(f) == both, 60,
                    "both sessions listing as READY")
    assert {s.get("name") for s in listed.values()} == {name}, (
        f"the listed sessions carry names {sorted(str(s.get('name')) for s in listed.values())!r}"
    )

    for sid in (first_id, other_id):
        got = agc.get_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=sid)
        assert (got["sessionId"], got["name"], got["status"]) == (sid, name, "READY"), (
            f"GetCodeInterpreterSession read {got['name']!r} in status {got['status']!r}"
        )

    _stop(agc, first_id)
    after = _until(lambda: agc.get_code_interpreter_session(
        codeInterpreterIdentifier=_TOOL, sessionId=first_id)["status"],
        lambda st: st == "TERMINATED", 60, "the first session terminating")
    still = agc.get_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=other_id)
    assert (after, still["status"]) == ("TERMINATED", "READY"), (
        f"stopping one session left statuses {after!r} and {still['status']!r}; "
        "the two tokens must name two independent sessions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
