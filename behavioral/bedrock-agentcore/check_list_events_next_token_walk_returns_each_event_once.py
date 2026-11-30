"""list-events-next-token-walk-returns-each-event-once."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-next-token-walk-returns-each-event-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# Shapes the model declares for a memory id, an event id and a memory record id.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_EVENT_ID = re.compile(r"[0-9]+#[a-fA-F0-9]+")

_EVENTS = 5
_PAGE = 2


def _memory_name(ctx) -> str:
    raw = ctx.unique_name("pagedevents")
    return "".join(c for c in raw if c.isalnum())[:40]


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory once it is settled and wait until a read reports it gone."""
    deadline = time.monotonic() + 300
    requested = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "DELETING", "UPDATING") and not requested:
            try:
                control.delete_memory(memoryId=memory_id)
                requested = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        time.sleep(2)
    raise AssertionError(f"memory {memory_id} was still present 300 s after its delete")


def _await_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 300
    status = None
    while time.monotonic() < deadline:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status in ("ACTIVE", "FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"memory {memory_id} settled in status {status!r}, expected 'ACTIVE'"


def _write_event(data, memory_id, actor, session, when, text):
    """CreateEvent, retried only while a fresh memory still reports it is not ready."""
    for attempt in range(8):
        try:
            event_id = data.create_event(
                memoryId=memory_id,
                actorId=actor,
                sessionId=session,
                eventTimestamp=when,
                payload=[{"conversational": {"content": {"text": text}, "role": "USER"}}],
            )["event"]["eventId"]
            assert _EVENT_ID.fullmatch(event_id), (
                f"CreateEvent returned an event id of shape {event_id!r}"
            )
            return event_id
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "not active" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"memory {memory_id} never accepted CreateEvent")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Walking ListEvents by each page's nextToken yields every event of the session exactly once,
    in the order of the single unpaged listing, and the last page carries no nextToken.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned an id of shape {memory_id!r}"
    _await_active(control, memory_id)

    actor = "sim2real-pager"
    session = ctx.unique_name("sess").replace("_", "-")[:60]
    base = datetime.now(timezone.utc) - timedelta(minutes=5)
    written = [
        _write_event(data, memory_id, actor, session, base + timedelta(seconds=i), f"turn {i}")
        for i in range(_EVENTS)
    ]
    assert len(set(written)) == _EVENTS, f"CreateEvent returned repeated ids {written!r}"

    scope = {"memoryId": memory_id, "actorId": actor, "sessionId": session}
    deadline = time.monotonic() + 60
    while True:
        whole = data.list_events(maxResults=100, **scope)
        unpaged = [e["eventId"] for e in whole["events"]]
        if set(unpaged) == set(written) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(written), (
        f"the unpaged listing holds {len(unpaged)} events, expected the {_EVENTS} written: "
        f"{unpaged!r} vs {written!r}"
    )
    assert "nextToken" not in whole, "a listing holding every event still returned a nextToken"

    walked: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(10):
        kwargs = dict(scope, maxResults=_PAGE)
        if token:
            kwargs["nextToken"] = token
        page = data.list_events(**kwargs)
        ids = [e["eventId"] for e in page["events"]]
        sizes.append(len(ids))
        assert len(ids) <= _PAGE, f"a page of maxResults={_PAGE} held {len(ids)} events"
        walked.extend(ids)
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"the walk was still handing out tokens after 10 pages: {sizes!r}")

    assert len(walked) == len(set(walked)), f"the walk repeated an event: {walked!r}"
    assert walked == unpaged, (
        f"the walk by nextToken returned {walked!r}, expected the unpaged order {unpaged!r}"
    )
    assert len(sizes) >= -(-_EVENTS // _PAGE), (
        f"{_EVENTS} events at {_PAGE} per page came back in only {len(sizes)} pages: {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
