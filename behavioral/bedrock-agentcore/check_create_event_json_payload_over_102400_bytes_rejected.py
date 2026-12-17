"""create-event-json-payload-over-102400-bytes-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-json-payload-over-102400-bytes-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

JSON_LIMIT = 102400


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
    """A JSON payload whose serialized content is exactly 102,400 bytes is stored and read back
    intact, while one byte more refuses the event with ValidationException naming both sizes.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_evjson_"), eventExpiryDuration=3,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _await_active(control, memory_id)

    actor, session = "json-actor", "json-session"

    def send(content):
        return agentcore.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session,
            eventTimestamp=datetime.now(timezone.utc), payload=[{"json": {"content": content}}],
        )

    # A JSON string value: its serialized size is its characters plus the two quotes.
    oversized = "j" * (JSON_LIMIT - 1)
    got = _refusal(lambda: send(oversized))
    assert got == (
        "ValidationException",
        f"JSON payload size of {JSON_LIMIT + 1} bytes exceeds the maximum allowed size of "
        f"{JSON_LIMIT} bytes",
    ), f"a {JSON_LIMIT + 1}-byte JSON payload was answered with {got!r}"

    # Written after the refusal, so once it is listed the refused request would be too.
    fitting = "j" * (JSON_LIMIT - 2)
    kept_id = send(fitting)["event"]["eventId"]

    stored = agentcore.get_event(
        memoryId=memory_id, actorId=actor, sessionId=session, eventId=kept_id
    )["event"]["payload"]
    assert len(stored) == 1, f"the accepted event holds {len(stored)} payload entries, expected 1"
    content = stored[0]["json"]["content"]
    assert content == fitting, (
        f"the stored JSON differs from what was sent: a {type(content).__name__} of "
        f"length {len(content)}, expected a string of {JSON_LIMIT - 2} characters"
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
