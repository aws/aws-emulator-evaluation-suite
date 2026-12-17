"""ingest-data-rejected-until-memory-gains-a-strategy."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-rejected-until-memory-gains-a-strategy"
GROUP = "memory-ingest"
SERVICES = ["bedrock-agentcore"]

_NO_STRATEGY = "Memory has no eligible strategy to ingest content into"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _memory(ctl, memory_id: str) -> dict | None:
    """The memory's description, or None once it no longer exists."""
    try:
        return ctl.get_memory(memoryId=memory_id)["memory"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _busy(mem: dict | None) -> bool:
    """True while the memory or one of its strategies is still provisioning."""
    if mem is None:
        return False
    states = [mem["status"]] + [s.get("status") for s in mem.get("strategies", [])]
    return any(s in ("CREATING", "UPDATING") for s in states)


def _settled(ctl, memory_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while _busy(mem := _memory(ctl, memory_id)):
        assert time.monotonic() < deadline, f"memory still provisioning after {budget_s:.0f}s: {mem!r}"
        time.sleep(2)
    assert mem is not None, "memory disappeared while it was being provisioned"
    return mem


def _drop_memory(ctl, memory_id: str, budget_s: float = 300.0) -> None:
    """Delete the memory once nothing in it is provisioning, then wait until it reads as gone."""
    deadline = time.monotonic() + budget_s
    while _busy(_memory(ctl, memory_id)):
        if time.monotonic() > deadline:
            raise AssertionError("memory still provisioning when its teardown ran out of time")
        time.sleep(2)
    try:
        ctl.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while _memory(ctl, memory_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError("memory still readable after DeleteMemory and the teardown budget")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData refuses a memory that has no extraction strategy while CreateEvent still stores
    into it, and the identical ingest is accepted once UpdateMemory adds a strategy.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-ingest-data.html
    """
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_ingstr_").replace("-", "_")[:48]
    memory_id = ctl.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK},
        description="sim2real memory that starts without a strategy",
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(ctl, mid))
    mem = _settled(ctl, memory_id, 300)
    assert mem["status"] == "ACTIVE", f"memory settled in {mem['status']!r}, expected 'ACTIVE'"
    assert not mem.get("strategies"), f"a memory created without strategies lists {mem.get('strategies')!r}"

    actor = ctx.unique_name("sim2real-actor-")
    session = ctx.unique_name("sim2real-sess-")
    note = "The loading dock on the north side reopens on Monday mornings."

    def ingest():
        return data.ingest_data(
            memoryId=memory_id, actorId=actor, sessionId=session, contentTimestamp=datetime.now(timezone.utc),
            source={"inline": {"payload": [{"conversational": {"content": {"text": note}, "role": "USER"}}]}},
        )

    event = data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session, eventTimestamp=datetime.now(timezone.utc),
        payload=[{"conversational": {"content": {"text": note}, "role": "USER"}}],
    )["event"]
    read = data.get_event(memoryId=memory_id, actorId=actor, sessionId=session, eventId=event["eventId"])["event"]
    assert read["payload"][0]["conversational"]["content"]["text"] == note, (
        f"the strategy-less memory did not store the event as sent: {read['payload']!r}"
    )

    refused = _refusal(ingest)
    assert refused == ("ValidationException", _NO_STRATEGY), (
        f"IngestData on a memory with no strategy was answered {refused!r}"
    )

    ctl.update_memory(memoryId=memory_id, memoryStrategies={"addMemoryStrategies": [
        {"semanticMemoryStrategy": {"name": "sim2real_notes", "namespaceTemplates": ["/notes/{actorId}"]}},
    ]})
    mem = _settled(ctl, memory_id, 300)
    states = [(s["name"], s.get("status")) for s in mem.get("strategies", [])]
    assert mem["status"] == "ACTIVE" and states == [("sim2real_notes", "ACTIVE")], (
        f"after UpdateMemory the memory is {mem['status']!r} with strategies {states!r}"
    )

    deadline = time.monotonic() + 120
    attempts = 0
    while True:
        attempts += 1
        try:
            accepted = ingest()
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if got != ("ValidationException", _NO_STRATEGY) or attempts >= 10 or time.monotonic() > deadline:
                raise AssertionError(f"IngestData after a strategy was added was still answered {got!r}") from exc
            time.sleep(min(2 * attempts, 12))
    assert accepted["sessionId"] == session, (
        f"the accepted ingest reported session {accepted['sessionId']!r}, not the one it was sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
