"""list-events-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# Shapes the model declares for a memory id, an event id and a memory record id.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_EVENT_ID = re.compile(r"[0-9]+#[a-fA-F0-9]+")

_EVENTS = 3
_PAGE = 2
# A token of a plausible shape that no ListEvents call ever handed out.
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLWV2ZW50LWN1cnNvcg=="


def _memory_name(ctx) -> str:
    raw = ctx.unique_name("forgedcursor")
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListEvents refuses a nextToken it never issued, while the token its own first page handed
    out continues the same session's listing to the events the first page left out.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned an id of shape {memory_id!r}"
    _await_active(control, memory_id)

    actor = "sim2real-cursor"
    session = ctx.unique_name("sess").replace("_", "-")[:60]
    base = datetime.now(timezone.utc) - timedelta(minutes=5)
    written = [
        _write_event(data, memory_id, actor, session, base + timedelta(seconds=i), f"line {i}")
        for i in range(_EVENTS)
    ]
    scope = {"memoryId": memory_id, "actorId": actor, "sessionId": session}

    deadline = time.monotonic() + 60
    while True:
        listed = [e["eventId"] for e in data.list_events(maxResults=100, **scope)["events"]]
        if set(listed) == set(written) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(listed) == sorted(written), f"the session lists {listed!r}, wrote {written!r}"

    first = data.list_events(maxResults=_PAGE, **scope)
    head_ids = [e["eventId"] for e in first["events"]]
    issued = first.get("nextToken")
    assert issued, f"a first page of {len(head_ids)} of {_EVENTS} events carried no nextToken"

    got = _refusal(lambda: data.list_events(maxResults=_PAGE, nextToken=_FORGED_TOKEN, **scope))
    expected = ("ValidationException", "Invalid next token.")
    assert got == expected, f"an unissued nextToken was refused with {got!r}, expected {expected!r}"

    rest = data.list_events(maxResults=_PAGE, nextToken=issued, **scope)
    tail_ids = [e["eventId"] for e in rest["events"]]
    assert head_ids + tail_ids == listed, (
        f"the issued token continued to {tail_ids!r} after {head_ids!r}; the unpaged order is "
        f"{listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
