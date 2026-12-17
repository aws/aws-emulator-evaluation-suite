"""create-event-payload-of-101-messages-rejected."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-payload-of-101-messages-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_LIMIT = 100
_EXPECTED_MESSAGE = (
    "1 validation error detected: Value at 'payload' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_LIMIT}"
)


def _alnum(ctx, prefix: str, size: int) -> str:
    """A run-unique identifier of letters and digits only, as the memory id patterns demand."""
    return prefix + "".join(ch for ch in ctx.unique_name("x") if ch.isalnum())[:size]


def _turns(count: int, label: str) -> list:
    return [
        {"conversational": {"role": "USER" if i % 2 == 0 else "ASSISTANT",
                            "content": {"text": f"{label}-turn-{i:03d}"}}}
        for i in range(count)
    ]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected CreateEvent to be refused, but it returned {answer!r}")


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory once it has left CREATING, then wait until it reads back not found."""
    deadline = time.monotonic() + 420.0
    sent = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present in status {status!r} after teardown wait")
        time.sleep(2.0)


def _write(data, memory_id, actor, session, payload):
    """CreateEvent, retrying only the brief not-found window after the memory turns ACTIVE."""
    for attempt in range(8):
        try:
            return data.create_event(
                memoryId=memory_id, actorId=actor, sessionId=session,
                eventTimestamp=_dt.datetime.now(_dt.timezone.utc), payload=payload,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _converge(read, ready, what: str):
    """Repeat ``read`` until ``ready`` holds for its answer; raise once the wait is spent."""
    deadline = time.monotonic() + 60.0
    while True:
        try:
            answer = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            answer = None
        if answer is not None and ready(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not converge within 60 s; last answer {answer!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateEvent stores an event of exactly 100 messages in order, and refuses one of 101 messages
    with ValidationException, writing nothing to that session.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=_alnum(ctx, "sim2realcap", 30), eventExpiryDuration=3,
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))

    status = created["memory"]["status"]
    deadline = time.monotonic() + 300.0
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2.0)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert status == "ACTIVE", f"memory never became ACTIVE; last status {status!r}"

    actor = _alnum(ctx, "actor", 20)
    at_limit = _alnum(ctx, "full", 20)
    over_limit = _alnum(ctx, "over", 20)

    # The refused request comes first, so the stored event below converging bounds its absence.
    code, message = _refusal(
        lambda: _write(data, memory_id, actor, over_limit, _turns(_LIMIT + 1, "over"))
    )
    assert (code, message) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"expected ('ValidationException', {_EXPECTED_MESSAGE!r}), got {(code, message)!r}"
    )

    # The legal neighbour: exactly the limit is stored, every message in the order sent.
    stored = _write(data, memory_id, actor, at_limit, _turns(_LIMIT, "full"))
    event_id = stored["event"]["eventId"]
    read = _converge(
        lambda: data.get_event(memoryId=memory_id, actorId=actor, sessionId=at_limit,
                               eventId=event_id)["event"],
        lambda event: len(event["payload"]) == _LIMIT,
        "GetEvent of the stored event",
    )
    texts = [p["conversational"]["content"]["text"] for p in read["payload"]]
    assert texts == [f"full-turn-{i:03d}" for i in range(_LIMIT)], (
        f"GetEvent returned {len(texts)} messages, first {texts[:2]!r}, last {texts[-2:]!r}"
    )
    kept = _converge(
        lambda: data.list_events(memoryId=memory_id, actorId=actor, sessionId=at_limit,
                                 includePayloads=False)["events"],
        lambda events: event_id in [e["eventId"] for e in events],
        "ListEvents of the stored session",
    )
    assert len(kept) == 1, f"the stored session lists {len(kept)} events rather than its one"

    # With the later write visible, the refused session still holds nothing.
    refused = data.list_events(memoryId=memory_id, actorId=actor, sessionId=over_limit)["events"]
    assert refused == [], f"the refused session holds {len(refused)} event(s): {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
