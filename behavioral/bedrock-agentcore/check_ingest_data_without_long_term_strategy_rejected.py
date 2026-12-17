"""ingest-data-without-long-term-strategy-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ingest-data-without-long-term-strategy-rejected'
GROUP = 'memory-ingest'
SERVICES = ['bedrock-agentcore']

_FACT = "Remember that the greenhouse irrigation valve opens every morning at six."


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _drop_memory(control, memory_id, timeout_s=600.0):
    """Delete the memory and wait until a read answers not-found."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"memory still readable {timeout_s} s after its delete was accepted")


def _settled(control, memory_id, timeout_s=300.0):
    """The memory once it and every strategy it holds read ACTIVE; raises on FAILED or timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        states = [memory["status"]] + [s.get("status", "ACTIVE") for s in memory.get("strategies", [])]
        if "FAILED" in states:
            raise AssertionError(f"memory or strategy reached FAILED: {states!r}")
        if all(s == "ACTIVE" for s in states):
            return memory
        if time.monotonic() > deadline:
            raise AssertionError(f"memory not settled after {timeout_s} s: {states!r}")
        time.sleep(2)


def _records(data, memory_id, namespace):
    pages = data.get_paginator("list_memory_records").paginate(
        memoryId=memory_id, namespace=namespace
    )
    return [r for page in pages for r in page["memoryRecordSummaries"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData into a memory with no long-term strategy is refused; once a semantic strategy
    is added, the identical request is accepted and its content reaches a long-term record.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-ingest-data.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_nostrat_")[:48].replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    bare = _settled(control, memory_id)
    assert bare.get("strategies", []) == [], f"a memory created without strategies holds {bare['strategies']!r}"

    request = {
        "memoryId": memory_id,
        "source": {"inline": {"payload": [
            {"conversational": {"content": {"text": _FACT}, "role": "USER"}}
        ]}},
        "contentTimestamp": datetime.now(timezone.utc),
        "actorId": "gardener",
        "sessionId": "greenhouse-session",
    }

    refused = _refusal(lambda: data.ingest_data(**request))
    assert refused == (
        "ValidationException", "Memory has no eligible strategy to ingest content into"
    ), f"IngestData on a memory without strategies answered {refused!r}"

    control.update_memory(
        memoryId=memory_id,
        memoryStrategies={"addMemoryStrategies": [{"semanticMemoryStrategy": {
            "name": "garden", "namespaceTemplates": ["/garden/{actorId}"]}}]},
    )
    updated = _settled(control, memory_id)
    kinds = [s["type"] for s in updated["strategies"]]
    assert kinds == ["SEMANTIC"], f"after adding one semantic strategy the memory holds {kinds!r}"
    strategy_id = updated["strategies"][0]["strategyId"]
    assert _records(data, memory_id, "/garden/gardener") == [], (
        "the namespace held a record before any request was accepted"
    )

    accepted = data.ingest_data(**request)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the identical request answered {accepted['ResponseMetadata']['HTTPStatusCode']!r} "
        "once a strategy existed"
    )
    assert accepted["sessionId"] == "greenhouse-session", (
        f"IngestData echoed session {accepted['sessionId']!r}, expected 'greenhouse-session'"
    )

    deadline = time.monotonic() + 420
    found = []
    while not found:
        found = _records(data, memory_id, "/garden/gardener")
        if found:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the accepted ingest reached no record in /garden/gardener in 420 s")
        time.sleep(2)
    origins = {r["memoryStrategyId"] for r in found}
    assert origins == {strategy_id}, (
        f"records came from strategies {sorted(origins)!r}, expected only the one just added"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
