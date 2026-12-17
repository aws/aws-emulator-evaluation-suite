"""create-event-past-ten-megabytes-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-past-ten-megabytes-rejected"
GROUP = "memory-events"
SERVICES = ["bedrock-agentcore"]

_MESSAGES = 100
_MESSAGE_CHARS = 100_000
_OVER_BYTES = 10 * 1024 * 1024 + 1
_ACTOR = "bulk-writer"


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory; an id GetMemory no longer finds or one already DELETING is done."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    try:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    assert status == "DELETING", f"memory reads {status!r} after DeleteMemory, expected DELETING"


def _active(control, memory_id: str, budget_s: float = 420.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        assert status != "FAILED", "the memory settled FAILED instead of ACTIVE"
        if time.monotonic() > deadline:
            raise AssertionError(f"the memory was still {status!r} after {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("expected the oversized event to be refused, but CreateEvent accepted it")


def _session_events(data, memory_id: str, session_id: str) -> list:
    events: list = []
    kwargs = {"memoryId": memory_id, "sessionId": session_id, "actorId": _ACTOR,
              "includePayloads": False}
    while True:
        page = data.list_events(**kwargs)
        events.extend(page["events"])
        if not page.get("nextToken"):
            return events
        kwargs["nextToken"] = page["nextToken"]


def _listed_ids(data, memory_id: str, session_id: str, want: list, budget_s: float = 60.0) -> list:
    """Event ids ListEvents shows for the session, read until they equal ``want`` or time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = [e["eventId"] for e in _session_events(data, memory_id, session_id)]
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An event of 100 messages of 100,000 characters (10 MB) is stored whole, while a request
    past 10 MiB is refused with HTTP 413 and stores nothing: its session then lists only an
    event written after it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real-evlimit-").replace("-", "_")[:48]
    memory_id = control.create_memory(name=name, eventExpiryDuration=7)["memory"]["id"]
    ctx.on_cleanup(lambda m=memory_id: _drop_memory(control, m))
    _active(control, memory_id)

    texts = [f"{i:03d}" + chr(ord("a") + i % 26) * (_MESSAGE_CHARS - 3) for i in range(_MESSAGES)]
    stamp = datetime.datetime.now(datetime.timezone.utc)
    written = data.create_event(
        memoryId=memory_id,
        actorId=_ACTOR,
        sessionId="full-load",
        eventTimestamp=stamp,
        payload=[{"conversational": {"role": "USER", "content": {"text": t}}} for t in texts],
    )["event"]

    read = data.get_event(
        memoryId=memory_id, sessionId="full-load", actorId=_ACTOR, eventId=written["eventId"]
    )["event"]
    kept = [p["conversational"]["content"]["text"] for p in read["payload"]]
    assert len(kept) == _MESSAGES, f"GetEvent returned {len(kept)} messages, expected {_MESSAGES}"
    assert kept == texts, (
        f"stored messages differ from those sent; lengths {sorted({len(k) for k in kept})!r}"
    )

    answer = _refusal(
        lambda: data.create_event(
            memoryId=memory_id,
            actorId=_ACTOR,
            sessionId="over-load",
            eventTimestamp=stamp,
            payload=[{"blob": "z" * _OVER_BYTES}],
        )
    )
    assert answer == ("413", ""), f"an event body past 10 MiB answered {answer!r}"

    listed = _listed_ids(data, memory_id, "full-load", [written["eventId"]])
    assert listed == [written["eventId"]], (
        f"its session lists {len(listed)} event(s), expected only the accepted one"
    )
    after = data.create_event(
        memoryId=memory_id,
        actorId=_ACTOR,
        sessionId="over-load",
        eventTimestamp=datetime.datetime.now(datetime.timezone.utc),
        payload=[{"conversational": {"role": "USER", "content": {"text": "after the refusal"}}}],
    )["event"]["eventId"]
    leaked = _listed_ids(data, memory_id, "over-load", [after])
    assert leaked == [after], (
        f"the refused request's session lists {len(leaked)} event(s), expected only the one "
        "written after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
