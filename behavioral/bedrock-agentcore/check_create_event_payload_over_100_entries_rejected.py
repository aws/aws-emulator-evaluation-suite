"""create-event-payload-over-100-entries-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-payload-over-100-entries-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

ENTRY_LIMIT = 100


def _await_active(control, memory_id: str, budget_s: float = 240.0) -> None:
    """Poll GetMemory until the memory is ACTIVE; FAILED or the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"memory never became ACTIVE; last status {status!r}")
        time.sleep(2)


def _drop_memory(control, memory_id: str, budget_s: float = 600.0) -> None:
    """Delete the memory once it is out of CREATING, then wait until GetMemory reports it gone."""
    deadline = time.monotonic() + budget_s
    requested = False
    pause = 2.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present {budget_s}s into teardown ({status!r})")
        # Deletion runs in the background for a minute or more; back off to keep reads few.
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but a refusal was expected: {answer!r}")


def _event_ids(agentcore, memory_id: str, actor: str, session: str) -> list[str]:
    """Every event id ListEvents reports for one actor and session, across pages."""
    ids: list[str] = []
    kwargs = {"memoryId": memory_id, "actorId": actor, "sessionId": session,
              "includePayloads": False}
    while True:
        page = agentcore.list_events(**kwargs)
        ids.extend(e["eventId"] for e in page["events"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An event carries at most 100 payload entries: 100 are stored and read back, while 101
    refuse the event with ValidationException and nothing is added to the session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CreateEvent.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_evcount_"), eventExpiryDuration=3,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _await_active(control, memory_id)

    actor, session = "count-actor", "count-session"

    def send(n):
        turns = [
            {"conversational": {"content": {"text": f"turn-{i:03d}"},
                                "role": "USER" if i % 2 == 0 else "ASSISTANT"}}
            for i in range(n)
        ]
        return agentcore.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session,
            eventTimestamp=datetime.now(timezone.utc), payload=turns,
        )

    got = _refusal(lambda: send(ENTRY_LIMIT + 1))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'payload' failed to satisfy constraint: "
        f"Member must have length less than or equal to {ENTRY_LIMIT}",
    ), f"an event of {ENTRY_LIMIT + 1} entries was answered with {got!r}"

    # Written after the refusal, so once it is listed the refused request would be too.
    kept_id = send(ENTRY_LIMIT)["event"]["eventId"]

    stored = agentcore.get_event(
        memoryId=memory_id, actorId=actor, sessionId=session, eventId=kept_id
    )["event"]["payload"]
    texts = sorted(p["conversational"]["content"]["text"] for p in stored)
    assert texts == [f"turn-{i:03d}" for i in range(ENTRY_LIMIT)], (
        f"the accepted event reads back {len(texts)} entries, first {texts[:2]!r}; "
        f"expected turn-000..turn-{ENTRY_LIMIT - 1:03d}"
    )

    deadline = time.monotonic() + 30
    listed = _event_ids(agentcore, memory_id, actor, session)
    while kept_id not in listed and time.monotonic() < deadline:
        time.sleep(1)
        listed = _event_ids(agentcore, memory_id, actor, session)
    assert listed == [kept_id], (
        f"the session lists {len(listed)} event(s); expected only the accepted one, "
        f"present={kept_id in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
