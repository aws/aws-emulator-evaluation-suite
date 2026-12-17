"""create-event-over-ten-megabytes-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-over-ten-megabytes-rejected"
GROUP = "memory-events"
SERVICES = ["bedrock-agentcore"]

_SETTLING = {"CREATING", "UPDATING", "DELETING"}
_MIB = 1024 * 1024


def _swallow_missing(undo):
    """A cleanup that treats only ResourceNotFoundException as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _drop_memory(control, memory_id):
    """Delete the memory once it is settled and wait until a read reports it gone."""
    deadline = time.monotonic() + 420.0
    asked = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in _SETTLING:
            control.delete_memory(memoryId=memory_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: memory still present at {status!r}")
        time.sleep(2.0)


def _memory(ctx, control):
    name = ("s2rbig" + ctx.unique_name("").replace("-", ""))[:48]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda: _drop_memory(control, memory_id))
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 120.0)))
    status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    while status == "CREATING":
        if time.monotonic() > deadline:
            raise AssertionError("memory still CREATING at the wait deadline")
        time.sleep(2.0)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert status == "ACTIVE", f"memory settled at {status!r}, expected 'ACTIVE'"
    return memory_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateEvent refuses an event past 10 MiB with HTTP 413 and stores nothing for its session,
    while an event 1 KiB under 10 MiB is stored and read back whole.
    """
    control = ctx.client("bedrock-agentcore-control")
    # One attempt: a refused upload of this size is not resent.
    data = ctx.client("bedrock-agentcore", config=Config(read_timeout=180, retries={"max_attempts": 1}))
    memory_id = _memory(ctx, control)
    actor = ctx.unique_name("actor")
    kept_session = "k" + ctx.unique_name("")[-16:]
    big_session = "b" + ctx.unique_name("")[-16:]

    kept_blob = "QUFB" * ((10 * _MIB - 1024) // 4)
    made = data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=kept_session,
        eventTimestamp=datetime.now(timezone.utc), payload=[{"blob": kept_blob}],
    )
    event_id = made["event"]["eventId"]
    ctx.on_cleanup(_swallow_missing(lambda: data.delete_event(
        memoryId=memory_id, actorId=actor, sessionId=kept_session, eventId=event_id)))
    read = data.get_event(memoryId=memory_id, actorId=actor, sessionId=kept_session, eventId=event_id)
    back = read["event"]["payload"][0]["blob"]
    assert back == kept_blob, f"the stored blob came back with {len(back)} characters, sent {len(kept_blob)}"

    try:
        oversized = data.create_event(
            memoryId=memory_id, actorId=actor, sessionId=big_session,
            eventTimestamp=datetime.now(timezone.utc), payload=[{"blob": "QUFB" * (10 * _MIB // 4 + 1)}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
               exc.response["ResponseMetadata"]["HTTPStatusCode"])
    else:
        eid = oversized["event"]["eventId"]
        ctx.on_cleanup(_swallow_missing(lambda: data.delete_event(
            memoryId=memory_id, actorId=actor, sessionId=big_session, eventId=eid)))
        raise AssertionError("CreateEvent stored an event past 10 MiB")
    assert got == ("413", "", 413), f"the oversized event was refused as {got!r}, expected ('413', '', 413)"

    listed = data.list_events(memoryId=memory_id, actorId=actor, sessionId=big_session)["events"]
    assert listed == [], f"the refused event's session lists {len(listed)} event(s), expected none"
    kept = data.list_events(memoryId=memory_id, actorId=actor, sessionId=kept_session,
                            includePayloads=False)["events"]
    assert [e["eventId"] for e in kept] == [event_id], (
        f"the stored event's session lists {len(kept)} event(s), expected exactly the stored one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
