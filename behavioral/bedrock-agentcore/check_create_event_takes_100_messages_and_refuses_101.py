"""create-event-takes-100-messages-and-refuses-101."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-takes-100-messages-and-refuses-101"
GROUP = "memory-events"
SERVICES = ["bedrock-agentcore"]

_MAX_MESSAGES = 100


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _memory_status(ctl, memory_id: str) -> str | None:
    """The memory's status, or None once it no longer exists."""
    try:
        return ctl.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_memory(ctl, memory_id: str, budget_s: float = 240.0) -> None:
    """Delete the memory once it is out of CREATING, then wait until it reads as gone."""
    deadline = time.monotonic() + budget_s
    while _memory_status(ctl, memory_id) == "CREATING":
        if time.monotonic() > deadline:
            raise AssertionError("memory still CREATING when its teardown ran out of time")
        time.sleep(2)
    try:
        ctl.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while _memory_status(ctl, memory_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError("memory still readable after DeleteMemory and the teardown budget")
        time.sleep(2)


def _messages(count: int, tag: str) -> list[dict]:
    roles = ("USER", "ASSISTANT")
    return [
        {"conversational": {"content": {"text": f"{tag} turn {i:03d}"}, "role": roles[i % 2]}}
        for i in range(count)
    ]


def _all_events(data, memory_id: str, actor: str, session: str) -> list[dict]:
    events, token = [], None
    while True:
        kwargs = {"memoryId": memory_id, "actorId": actor, "sessionId": session, "includePayloads": True}
        if token:
            kwargs["nextToken"] = token
        page = data.list_events(**kwargs)
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateEvent stores an event of 100 messages, its fixed maximum, and refuses 101 outright,
    storing nothing of the over-long event, so a conversation turn is never silently truncated.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_evmax_").replace("-", "_")[:48]
    memory_id = ctl.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK},
        description="sim2real memory for an event message bound",
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(ctl, mid))

    deadline = time.monotonic() + 300
    while (status := _memory_status(ctl, memory_id)) == "CREATING":
        assert time.monotonic() < deadline, "memory stayed CREATING for 300s"
        time.sleep(2)
    assert status == "ACTIVE", f"memory settled in {status!r}, expected 'ACTIVE'"

    actor = ctx.unique_name("sim2real-actor-")
    kept_session = ctx.unique_name("sim2real-full-")
    refused_session = ctx.unique_name("sim2real-over-")

    stored = data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=kept_session,
        eventTimestamp=datetime.now(timezone.utc), payload=_messages(_MAX_MESSAGES, "kept"),
    )["event"]

    code, message = _refusal(lambda: data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=refused_session,
        eventTimestamp=datetime.now(timezone.utc), payload=_messages(_MAX_MESSAGES + 1, "over"),
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'payload' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_MESSAGES}",
    ), (
        f"a 101-message CreateEvent was answered {code!r} {message!r}"
    )

    deadline = time.monotonic() + 120
    while not (kept := _all_events(data, memory_id, actor, kept_session)):
        assert time.monotonic() < deadline, "the 100-message event never appeared in ListEvents"
        time.sleep(2)
    assert [e["eventId"] for e in kept] == [stored["eventId"]], (
        f"ListEvents on the accepted session returned {len(kept)} event(s), expected exactly the one stored"
    )
    texts = sorted(p["conversational"]["content"]["text"] for p in kept[0]["payload"])
    want = sorted(f"kept turn {i:03d}" for i in range(_MAX_MESSAGES))
    assert texts == want, f"the stored event holds {len(texts)} message(s), expected all {_MAX_MESSAGES}"

    over = _all_events(data, memory_id, actor, refused_session)
    assert over == [], f"the refused 101-message event left {len(over)} event(s) in its session"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
