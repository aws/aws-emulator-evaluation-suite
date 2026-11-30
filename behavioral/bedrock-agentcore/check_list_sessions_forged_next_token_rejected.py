"""list-sessions-forged-next-token-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-forged-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_FORGED = "bm90LWEtdG9rZW4tdGhpcy1zZXJ2aWNlLWlzc3VlZA=="


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory when it is out of a transition and wait until GetMemory misses it."""
    deadline = time.monotonic() + 300.0
    requested = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and status not in ("CREATING", "UPDATING", "DELETING"):
            control.delete_memory(memoryId=memory_id)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory teardown stopped at status {status!r}")
        time.sleep(2.0)


def _memory(ctx, control) -> str:
    name = "simparitytoken" + "".join(c for c in ctx.unique_name("t") if c.isalnum())[:30]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda: _drop_memory(control, memory_id))
    deadline = time.monotonic() + 240.0
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return memory_id
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"memory settled at {status!r}, expected 'ACTIVE'")
        time.sleep(2.0)


def _say(data, memory_id: str, actor: str, session: str) -> None:
    """Record one user turn; a write right after activation may be refused briefly."""
    delay = 2.0
    for attempt in range(10):
        try:
            data.create_event(
                memoryId=memory_id, actorId=actor, sessionId=session,
                eventTimestamp=dt.datetime.now(dt.timezone.utc),
                payload=[{"conversational": {"role": "USER", "content": {"text": "a turn"}}}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        page = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"a forged nextToken was accepted and answered {page!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessions follows the nextToken it issued to the actor's next session, and refuses a
    token it never issued with InvalidInputException, the same listing still paging afterwards.
    """
    data = ctx.client("bedrock-agentcore")
    control = ctx.client("bedrock-agentcore-control")

    memory_id = _memory(ctx, control)
    tail = "".join(c for c in ctx.unique_name("a") if c.isalnum())[-12:]
    actor = f"pager{tail}"
    sessions = {f"left{tail}", f"right{tail}"}
    for session in sorted(sessions):
        _say(data, memory_id, actor, session)

    deadline = time.monotonic() + 60.0
    while True:
        first = data.list_sessions(memoryId=memory_id, actorId=actor, maxResults=1)
        if first.get("nextToken") or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    issued = first.get("nextToken")
    assert issued, f"two sessions at maxResults=1 gave no nextToken: {first['sessionSummaries']!r}"
    second = data.list_sessions(memoryId=memory_id, actorId=actor, maxResults=1, nextToken=issued)
    walked = {s["sessionId"] for s in first["sessionSummaries"] + second["sessionSummaries"]}
    assert walked == sessions, f"the issued token walked {sorted(walked)!r}, expected {sorted(sessions)!r}"

    got = _refused(lambda: data.list_sessions(
        memoryId=memory_id, actorId=actor, maxResults=1, nextToken=_FORGED
    ))
    expected = ("InvalidInputException", "Invalid next token")
    assert got == expected, f"a forged nextToken was refused as {got!r}, expected {expected!r}"

    again = data.list_sessions(memoryId=memory_id, actorId=actor, maxResults=1, nextToken=issued)
    assert {s["sessionId"] for s in again["sessionSummaries"]} == {s["sessionId"] for s in second["sessionSummaries"]}, (
        f"after the refusal the issued token answered {again['sessionSummaries']!r}, "
        f"expected the same page as before {second['sessionSummaries']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
