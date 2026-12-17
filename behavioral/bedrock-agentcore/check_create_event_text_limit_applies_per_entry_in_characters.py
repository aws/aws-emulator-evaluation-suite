"""create-event-text-limit-applies-per-entry-in-characters."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-text-limit-applies-per-entry-in-characters"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

TEXT_LIMIT = 100000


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The 100,000 limit on conversational text counts characters in each payload entry: two full
    entries in one event, and an entry of 100,000 two-byte characters, are both stored whole, while
    an entry of 100,001 characters beside a full one refuses the event, naming that entry.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_evchars_"), eventExpiryDuration=3,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _await_active(control, memory_id)

    actor, session = "chars-actor", "chars-session"

    def send(texts):
        return agentcore.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session,
            eventTimestamp=datetime.now(timezone.utc),
            payload=[{"conversational": {"content": {"text": t}, "role": "USER"}} for t in texts],
        )["event"]["eventId"]

    question = "u" * (TEXT_LIMIT - 1) + "1"
    answer = "v" * (TEXT_LIMIT - 1) + "2"
    pair_id = send([question, answer])

    # A full first entry beside a second one character over: the refusal names the second entry.
    got = _refusal(lambda: send([question, "w" * (TEXT_LIMIT + 1)]))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'payload.2.member.conversational.content.text' "
        f"failed to satisfy constraint: Member must have length less than or equal to {TEXT_LIMIT}",
    ), f"an event whose second entry has {TEXT_LIMIT + 1} characters was answered with {got!r}"

    # Written after the refusal, so once it is listed the refused request would be too.
    accented = "\u00e9" * TEXT_LIMIT  # 2 bytes each in UTF-8
    wide_id = send([accented])

    def texts_of(event_id):
        payload = agentcore.get_event(
            memoryId=memory_id, actorId=actor, sessionId=session, eventId=event_id
        )["event"]["payload"]
        return sorted(p["conversational"]["content"]["text"] for p in payload)

    pair = texts_of(pair_id)
    assert pair == sorted([question, answer]), (
        f"the two-entry event reads back {len(pair)} entries of lengths {[len(t) for t in pair]}; "
        f"expected two of {TEXT_LIMIT}"
    )
    wide = texts_of(wide_id)
    assert wide == [accented], (
        f"the two-byte-character event reads back lengths {[len(t) for t in wide]}; "
        f"expected one entry of {TEXT_LIMIT} characters"
    )

    deadline = time.monotonic() + 30
    listed = _event_ids(agentcore, memory_id, actor, session)
    while wide_id not in listed and time.monotonic() < deadline:
        time.sleep(1)
        listed = _event_ids(agentcore, memory_id, actor, session)
    assert sorted(listed) == sorted([pair_id, wide_id]), (
        f"the session lists {len(listed)} event(s); expected exactly the two accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
