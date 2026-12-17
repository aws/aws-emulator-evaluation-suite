"""create-event-message-text-over-limit-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-message-text-over-limit-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_LIMIT = 100_000


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of a transitional state, then wait until it is gone."""
    end = time.monotonic() + 600
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > end:
            raise AssertionError(f"memory still present in status {status!r} after 600s")
        time.sleep(2.0)


def _say(text: str) -> list[dict]:
    return [{"conversational": {"content": {"text": text}, "role": "USER"}}]


def _session_events(agc, memory_id: str, actor: str, session: str) -> list[dict]:
    req = {"memoryId": memory_id, "actorId": actor, "sessionId": session, "includePayloads": True}
    events: list[dict] = []
    for _ in range(10):
        page = agc.list_events(**req)
        events.extend(page["events"])
        if not page.get("nextToken"):
            return events
        req["nextToken"] = page["nextToken"]
    raise AssertionError("ListEvents for one session ran past 10 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A conversational message of exactly 100,000 characters is stored and read back whole, while
    one character more is refused with ValidationException and leaves no event in the session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    agc = ctx.client("bedrock-agentcore")
    control = ctx.client("bedrock-agentcore-control")

    name = ctx.unique_name("sim2real_msglimit_").replace("-", "_")[:48]
    memory = control.create_memory(name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    ready = _until(lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                   lambda s: s in ("ACTIVE", "FAILED"), 420, "the memory becoming ACTIVE")
    assert ready == "ACTIVE", f"the memory ended in status {ready!r}, not ACTIVE"

    actor = "sim2real-limit-actor"
    session = ctx.unique_name("sim2real-limit-")
    at_limit = ("abcdefghij" * (_LIMIT // 10))
    stored = agc.create_event(memoryId=memory_id, actorId=actor, sessionId=session,
                              eventTimestamp=datetime.now(timezone.utc), payload=_say(at_limit))["event"]
    event_id = stored["eventId"]
    ctx.on_cleanup(_teardown(lambda: agc.delete_event(memoryId=memory_id, actorId=actor,
                                                      sessionId=session, eventId=event_id),
                             "ResourceNotFoundException"))

    read = agc.get_event(memoryId=memory_id, actorId=actor, sessionId=session, eventId=event_id)["event"]
    text = read["payload"][0]["conversational"]["content"]["text"]
    assert text == at_limit, (
        f"the stored message reads back as {len(text)} characters, not the {_LIMIT} written"
    )

    over = at_limit + "k"
    code, message = _refused(lambda: agc.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session,
        eventTimestamp=datetime.now(timezone.utc), payload=_say(over)))
    expected = (
        "1 validation error detected: Value at 'payload.1.member.conversational.content.text' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_LIMIT}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {len(over)}-character message was refused with {code!r}: {message!r}"
    )

    listed = _until(lambda: _session_events(agc, memory_id, actor, session),
                    lambda evs: any(e["eventId"] == event_id for e in evs), 60,
                    "the stored event appearing in ListEvents")
    assert [e["eventId"] for e in listed] == [event_id], (
        f"the session lists {len(listed)} event(s); only the one at the limit should exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
