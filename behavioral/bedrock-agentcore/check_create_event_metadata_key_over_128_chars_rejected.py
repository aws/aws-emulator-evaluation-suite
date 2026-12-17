"""create-event-metadata-key-over-128-chars-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-metadata-key-over-128-chars-rejected"
GROUP = "memory-metadata-limits"
SERVICES = ["bedrock-agentcore"]

_KEY_LIMIT = 128
_TURN = [{"conversational": {"role": "USER", "content": {"text": "the parcel arrived on time"}}}]


def _key(length: int) -> str:
    """A metadata key of exactly ``length`` characters drawn from the documented key alphabet."""
    stem = "region.zone:shelf/"
    return (stem + "k" * length)[:length]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the over-long key was accepted; CreateEvent answered {answer!r}")


def _memory_name(ctx) -> str:
    raw = "".join(ch for ch in ctx.unique_name("sim2realmdkey") if ch.isalnum())
    return ("m" + raw)[:48]


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of CREATING, then wait until a read finds it gone."""
    deadline = time.monotonic() + 600
    requested = False
    pause = 1.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and status in ("ACTIVE", "FAILED"):
            control.delete_memory(memoryId=memory_id)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present after 600 s in status {status!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _await_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 420
    pause = 1.0
    status = None
    while time.monotonic() < deadline:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED":
            raise AssertionError("the memory reached FAILED instead of ACTIVE")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"the memory was not ACTIVE within 420 s; last status {status!r}")


def _session_events(data, memory_id: str, actor: str, session: str, **extra) -> list:
    events, token = [], None
    while True:
        page = data.list_events(memoryId=memory_id, actorId=actor, sessionId=session,
                                **extra, **({"nextToken": token} if token else {}))
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An event metadata key of exactly 128 characters is stored, read back and filterable, while
    one of 129 characters is refused with ValidationException and leaves no event behind.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=3,
        description="sim2real short-term memory holding events with long metadata keys",
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _await_active(control, memory_id)

    actor = ctx.unique_name("courier")
    kept_session = ctx.unique_name("kept")
    refused_session = ctx.unique_name("refused")
    at_limit, over_limit = _key(_KEY_LIMIT), _key(_KEY_LIMIT + 1)
    assert (len(at_limit), len(over_limit)) == (128, 129), "the probe keys have the wrong lengths"

    # The legal neighbour: a key of exactly the documented maximum.
    stored = data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=kept_session,
        eventTimestamp=datetime.now(timezone.utc), payload=_TURN,
        metadata={at_limit: {"stringValue": "dock-7"}},
    )["event"]
    event_id = stored["eventId"]
    ctx.on_cleanup(lambda eid=event_id: data.delete_event(
        memoryId=memory_id, actorId=actor, sessionId=kept_session, eventId=eid))

    fetched = data.get_event(memoryId=memory_id, actorId=actor, sessionId=kept_session,
                             eventId=event_id)["event"]
    assert fetched.get("metadata") == {at_limit: {"stringValue": "dock-7"}}, (
        f"GetEvent returned metadata keys {sorted(fetched.get('metadata') or {})!r} "
        f"for the event written with one 128-character key"
    )
    matched = _session_events(data, memory_id, actor, kept_session, filter={"eventMetadata": [{
        "left": {"metadataKey": at_limit}, "operator": "EQUALS_TO",
        "right": {"metadataValue": {"stringValue": "dock-7"}}}]})
    assert [e["eventId"] for e in matched] == [event_id], (
        f"filtering on the 128-character key matched {len(matched)} event(s), expected the one written"
    )

    code, message = _refusal(lambda: data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=refused_session,
        eventTimestamp=datetime.now(timezone.utc), payload=_TURN,
        metadata={over_limit: {"stringValue": "dock-7"}},
    ))
    expected = (
        "1 validation error detected: Value at 'metadata' failed to satisfy constraint: Map keys "
        f"must satisfy constraint: [Member must have length less than or equal to {_KEY_LIMIT}, "
        "Member must have length greater than or equal to 1, Member must satisfy regular "
        r"expression pattern: [a-zA-Z0-9\s._:/=+@-]*]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 129-character metadata key was answered {code!r} with message {message!r}"
    )

    left = _session_events(data, memory_id, actor, refused_session)
    assert left == [], f"the refused CreateEvent left {len(left)} event(s) in its session"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
