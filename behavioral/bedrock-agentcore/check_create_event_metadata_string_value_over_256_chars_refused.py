"""create-event-metadata-string-value-over-256-chars-refused."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-metadata-string-value-over-256-chars-refused"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_KEY = "order_ref"
_LIMIT = 256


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
    """Delete the memory once it has settled, then wait until GetMemory reports it missing."""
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


def _short_term_memory(ctx, control) -> str:
    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_evval"))[:48]
    memory_id = control.create_memory(
        name=name,
        description="sim2real event metadata value length bound",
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
    """CreateEvent stores a metadata stringValue of exactly 256 characters as written and refuses
    one of 257 with ValidationException, leaving the session holding only the accepted event.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _short_term_memory(ctx, control)
    actor = ctx.unique_name("buyer")
    session = ctx.unique_name("checkout")

    stem = "".join(c for c in ctx.unique_name("ord") if c.isalnum()) + "/"
    at_limit = (stem * (_LIMIT // len(stem) + 1))[:_LIMIT]

    def _send(value: str):
        return data.create_event(
            memoryId=memory_id,
            actorId=actor,
            sessionId=session,
            eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
            payload=[{"conversational": {"role": "USER", "content": {"text": "Where is my parcel?"}}}],
            metadata={_KEY: {"stringValue": value}},
        )

    # Positive control: the value at the limit is accepted.
    event_id = _send(at_limit)["event"]["eventId"]
    ctx.on_cleanup(
        lambda eid=event_id: data.delete_event(
            memoryId=memory_id, actorId=actor, sessionId=session, eventId=eid
        )
    )

    code, message = _refusal(lambda: _send(at_limit + "q"))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value at 'metadata.{_KEY}.member.stringValue' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"the {_LIMIT + 1}-character value drew {code!r}: {message!r}"

    got = data.get_event(memoryId=memory_id, actorId=actor, sessionId=session, eventId=event_id)
    value = got["event"].get("metadata", {}).get(_KEY, {}).get("stringValue")
    assert value == at_limit, (
        f"GetEvent returned a value of {len(value or '')} characters, not the one written: {value!r}"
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
