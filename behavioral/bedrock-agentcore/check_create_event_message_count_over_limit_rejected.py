"""create-event-message-count-over-limit-rejected."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-message-count-over-limit-rejected"
GROUP = "memory-limits"
SERVICES = ["bedrock-agentcore"]

_ACTOR = "bulk-writer"
_LIMIT = 100  # messages per CreateEvent, a fixed limit


def _settled_status(control, memory_id: str, budget_s: float) -> str:
    """Poll GetMemory every 2 s until the status is no longer CREATING."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _delete_memory(ctx, control, memory_id: str) -> None:
    """DeleteMemory after CREATING ends; ResourceNotFoundException means nothing is left."""
    try:
        _settled_status(control, memory_id, min(40.0, (ctx.time_left() or 40.0) - 5))
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; raises when it is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {out.get('event', {}).get('eventId')!r}")


def _messages(count: int, tag: str) -> list:
    roles = ("USER", "ASSISTANT")
    return [
        {"conversational": {"content": {"text": f"{tag} line {i}"}, "role": roles[i % 2]}}
        for i in range(count)
    ]


def _session_events(agentcore, memory_id: str, session: str) -> list:
    out, token = [], None
    while True:
        kwargs = dict(memoryId=memory_id, actorId=_ACTOR, sessionId=session, maxResults=100)
        if token:
            kwargs["nextToken"] = token
        page = agentcore.list_events(**kwargs)
        out.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One CreateEvent carries at most 100 messages: 100 are stored in order as one event,
    101 are refused and leave no event behind.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name="sim2real_" + uuid.uuid4().hex[:20], eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _delete_memory(ctx, control, mid))
    status = _settled_status(control, memory_id, min(300.0, (ctx.time_left() or 300.0) - 60))
    assert status == "ACTIVE", f"memory settled on {status!r}, expected ACTIVE"

    session = "bulk-" + uuid.uuid4().hex[:16]
    when = datetime.now(timezone.utc) - timedelta(minutes=5)

    code, message = _refused(lambda: agentcore.create_event(
        memoryId=memory_id, actorId=_ACTOR, sessionId=session, eventTimestamp=when,
        payload=_messages(_LIMIT + 1, "over"),
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'payload' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    ), f"101 messages answered {code!r} {message!r}"
    assert _session_events(agentcore, memory_id, session) == [], (
        "the refused 101-message event was stored"
    )

    stored = agentcore.create_event(
        memoryId=memory_id, actorId=_ACTOR, sessionId=session, eventTimestamp=when,
        payload=_messages(_LIMIT, "at"),
    )["event"]["eventId"]
    events = _session_events(agentcore, memory_id, session)
    assert [e["eventId"] for e in events] == [stored], (
        f"session lists {len(events)} events after the accepted write, expected 1"
    )
    texts = [p["conversational"]["content"]["text"] for p in events[0]["payload"]]
    assert texts == [f"at line {i}" for i in range(_LIMIT)], (
        f"stored event holds {len(texts)} messages; first {texts[:2]!r}, last {texts[-1:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
