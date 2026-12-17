"""ingest-data-leaves-no-short-term-event-or-session."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ingest-data-leaves-no-short-term-event-or-session'
GROUP = 'memory-ingest'
SERVICES = ['bedrock-agentcore']

_ACTOR = "courier"
_EVENT_SESSION = "logged-session"
_INGEST_SESSION = "ingested-session"


def _drop_memory(control, memory_id, timeout_s=600.0):
    """Delete the memory and wait until a read answers not-found."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"memory still readable {timeout_s} s after its delete was accepted")


def _memory_ready(control, memory_id, timeout_s=300.0):
    deadline = time.monotonic() + timeout_s
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        states = [memory["status"]] + [s.get("status", "ACTIVE") for s in memory.get("strategies", [])]
        if "FAILED" in states:
            raise AssertionError(f"memory or strategy reached FAILED: {states!r}")
        if all(s == "ACTIVE" for s in states):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"memory not ACTIVE after {timeout_s} s: {states!r}")
        time.sleep(2)


def _sessions(data, memory_id):
    pages = data.get_paginator("list_sessions").paginate(memoryId=memory_id, actorId=_ACTOR)
    return {s["sessionId"] for page in pages for s in page["sessionSummaries"]}


def _events(data, memory_id, session):
    pages = data.get_paginator("list_events").paginate(
        memoryId=memory_id, actorId=_ACTOR, sessionId=session
    )
    return [e for page in pages for e in page["events"]]


def _records(data, memory_id, session):
    pages = data.get_paginator("list_memory_records").paginate(
        memoryId=memory_id, namespace=f"/trips/{_ACTOR}/{session}"
    )
    return [r for page in pages for r in page["memoryRecordSummaries"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Content sent through IngestData reaches long-term records but never becomes a short-term
    event: its session stays out of ListSessions and ListEvents, where a CreateEvent twin appears.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-ingest-data.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_shortterm_")[:48].replace("-", "_")
    memory_id = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        memoryStrategies=[{"semanticMemoryStrategy": {
            "name": "trips", "namespaceTemplates": ["/trips/{actorId}/{sessionId}"]}}],
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _memory_ready(control, memory_id)

    message = {"conversational": {
        "content": {"text": "I always take the river route when delivering to the harbour."},
        "role": "USER",
    }}
    now = datetime.now(timezone.utc)
    logged = data.create_event(
        memoryId=memory_id, actorId=_ACTOR, sessionId=_EVENT_SESSION,
        eventTimestamp=now, payload=[message],
    )["event"]["eventId"]
    ingested = data.ingest_data(
        memoryId=memory_id, actorId=_ACTOR, sessionId=_INGEST_SESSION,
        contentTimestamp=now, source={"inline": {"payload": [message]}},
    )
    assert ingested["sessionId"] == _INGEST_SESSION, (
        f"IngestData echoed session {ingested['sessionId']!r}, expected {_INGEST_SESSION!r}"
    )

    # Both writes feed extraction; waiting for the ingested session's own record proves that
    # IngestData's content was processed before its short-term absence is read.
    deadline = time.monotonic() + 420
    while not _records(data, memory_id, _INGEST_SESSION):
        if time.monotonic() > deadline:
            raise AssertionError(f"no record reached the {_INGEST_SESSION!r} namespace in 420 s")
        time.sleep(2)

    deadline = time.monotonic() + 60
    sessions = _sessions(data, memory_id)
    while _EVENT_SESSION not in sessions:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListSessions never showed the CreateEvent session: {sorted(sessions)!r}")
        time.sleep(2)
        sessions = _sessions(data, memory_id)
    assert _INGEST_SESSION not in sessions, (
        f"ListSessions lists the IngestData session: {sorted(sessions)!r}"
    )

    twin = [e["eventId"] for e in _events(data, memory_id, _EVENT_SESSION)]
    assert twin == [logged], f"the CreateEvent session lists events {twin!r}, expected its one event"
    stray = _events(data, memory_id, _INGEST_SESSION)
    assert stray == [], f"the IngestData session lists {len(stray)} event(s): {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
