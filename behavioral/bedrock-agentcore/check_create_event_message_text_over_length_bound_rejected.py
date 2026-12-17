"""create-event-message-text-over-length-bound-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-message-text-over-length-bound-rejected"
GROUP = "memory-limits"
SERVICES = ["bedrock-agentcore"]

_TEXT_MAX = 100000
_PATTERN = "0123456789abcdef"
_EVENT_ID = re.compile(r"[0-9]+#[a-fA-F0-9]+")


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _text(length: int) -> str:
    """A text of exactly ``length`` characters whose content shows any truncation or reorder."""
    return (_PATTERN * (length // len(_PATTERN) + 1))[:length]


def _memory_name(ctx) -> str:
    raw = ctx.unique_name()
    return "".join(ch for ch in raw if ch.isalnum())[:48]


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory and wait until reads report it gone."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"memory still readable 300 s after its delete (status {status!r})")


def _await_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 420
    status = None
    while time.monotonic() < deadline:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        assert status != "FAILED", "memory creation ended FAILED"
        time.sleep(2)
    raise AssertionError(f"memory not ACTIVE within 420 s; last status {status!r}")


def _session_events(data, memory_id: str, actor: str, session: str) -> list:
    events, token = [], None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = data.list_events(
            memoryId=memory_id, actorId=actor, sessionId=session, includePayloads=False, **kwargs
        )
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A conversational message text of 100001 characters is refused and nothing is stored, while a
    text of exactly 100000 characters is stored and read back whole.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = _memory_name(ctx)
    created = control.create_memory(
        name=name,
        description="memory for a message length bound",
        eventExpiryDuration=7,
        tags={"scenario": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    assert re.fullmatch(re.escape(name) + "-[a-zA-Z0-9]{10}", memory_id), (
        f"CreateMemory id is not the name plus a 10-character suffix ({len(memory_id)} characters)"
    )
    _await_active(control, memory_id)

    actor = ctx.unique_name("actor-")
    session = ctx.unique_name("sess-")

    def write(text: str):
        return data.create_event(
            memoryId=memory_id,
            actorId=actor,
            sessionId=session,
            eventTimestamp=datetime.now(timezone.utc),
            payload=[{"conversational": {"role": "USER", "content": {"text": text}}}],
        )

    code, message = _error(lambda: write(_text(_TEXT_MAX + 1)))
    assert code == "ValidationException", f"over-long text refused with {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'payload.1.member.conversational.content.text' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_TEXT_MAX}"
    )
    assert message == expected, f"over-long text refusal message was {message!r}"
    assert _session_events(data, memory_id, actor, session) == [], (
        "the refused over-long event is listed in the session"
    )

    sent = _text(_TEXT_MAX)
    event_id = write(sent)["event"]["eventId"]
    assert _EVENT_ID.fullmatch(event_id), (
        f"CreateEvent eventId is not digits, '#' and hex ({len(event_id)} characters)"
    )
    fetched = data.get_event(
        memoryId=memory_id, actorId=actor, sessionId=session, eventId=event_id
    )["event"]
    stored = fetched["payload"][0]["conversational"]["content"]["text"]
    assert len(stored) == _TEXT_MAX, f"stored text has {len(stored)} characters, sent {_TEXT_MAX}"
    assert stored == sent, "stored text at the length bound differs from the text sent"

    deadline = time.monotonic() + 60
    listed = []
    while event_id not in listed and time.monotonic() < deadline:
        listed = [e["eventId"] for e in _session_events(data, memory_id, actor, session)]
        if event_id not in listed:
            time.sleep(2)
    assert listed == [event_id], f"session lists {len(listed)} events, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
