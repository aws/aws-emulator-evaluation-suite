"""create-event-metadata-over-15-entries-refused."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-metadata-over-15-entries-refused"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_MAX_ENTRIES = 15


def _left(ctx, cap: float) -> float:
    """Seconds to wait: ``cap``, or less when the check's own budget is nearly spent."""
    remaining = ctx.time_left()
    return cap if remaining is None else max(10.0, min(cap, remaining - 30.0))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory when it is not mid-transition; done once GetMemory answers not found."""
    stop = time.monotonic() + 600.0
    sent = False
    pause = 2.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > stop:
            raise AssertionError(f"memory still present 600s into teardown (status {status!r})")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _memory(ctx, control) -> str:
    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_evcount"))[:48]
    memory_id = control.create_memory(
        name=name,
        description="sim2real event metadata entry count bound",
        eventExpiryDuration=3,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    stop = time.monotonic() + _left(ctx, 420.0)
    status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    while status == "CREATING":
        if time.monotonic() > stop:
            raise AssertionError("the memory was still CREATING when the wait ran out")
        time.sleep(2.0)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert status == "ACTIVE", f"the memory settled in {status!r}, not ACTIVE"
    return memory_id


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateEvent keeps all 15 metadata entries of an event that carries the maximum, and refuses
    an event with 16 entries with ValidationException, storing nothing for it.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _memory(ctx, control)
    actor = ctx.unique_name("agent")
    session = ctx.unique_name("visit")
    tag = "".join(c for c in ctx.unique_name("v") if c.isalnum())

    full = {f"attr{n:02d}": {"stringValue": f"{tag}-{n}"} for n in range(1, _MAX_ENTRIES + 1)}
    one_more = dict(full, attr16={"stringValue": f"{tag}-16"})

    def _send(metadata: dict):
        return data.create_event(
            memoryId=memory_id,
            actorId=actor,
            sessionId=session,
            eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
            payload=[{"conversational": {"role": "USER", "content": {"text": "Book a table for two."}}}],
            metadata=metadata,
        )

    # Positive control: exactly the maximum number of entries is accepted.
    event_id = _send(full)["event"]["eventId"]
    ctx.on_cleanup(
        lambda eid=event_id: data.delete_event(
            memoryId=memory_id, actorId=actor, sessionId=session, eventId=eid
        )
    )

    code, message = _refusal(lambda: _send(one_more))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'metadata' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_ENTRIES}",
    ), f"an event with {_MAX_ENTRIES + 1} metadata entries drew {code!r}: {message!r}"

    got = data.get_event(memoryId=memory_id, actorId=actor, sessionId=session, eventId=event_id)
    stored = got["event"].get("metadata", {})
    assert stored == full, (
        f"GetEvent returned {len(stored)} metadata entries that differ from the {_MAX_ENTRIES} "
        f"written: {sorted(stored)!r}"
    )

    ids, token = [], None
    while True:
        args = {"memoryId": memory_id, "actorId": actor, "sessionId": session, "maxResults": 20}
        if token:
            args["nextToken"] = token
        page = data.list_events(**args)
        ids.extend(e["eventId"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            break
    assert ids == [event_id], f"the session lists {len(ids)} event(s), expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
