"""ingest-data-more-than-100-payload-items-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ingest-data-more-than-100-payload-items-rejected'
GROUP = 'memory-ingest'
SERVICES = ['bedrock-agentcore']

_MAX_ITEMS = 100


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


def _memory_ready(control, memory_id, timeout_s=300.0):
    deadline = time.monotonic() + timeout_s
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        states = [memory["status"]] + [s.get("status", "ACTIVE") for s in memory.get("strategies", [])]
        if "FAILED" in states:
            raise AssertionError(f"memory or strategy reached FAILED: {states!r}")
        if all(s == "ACTIVE" for s in states):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"memory not ACTIVE after {timeout_s} s: {states!r}")
        time.sleep(2)


def _records(data, memory_id, namespace):
    pages = data.get_paginator("list_memory_records").paginate(
        memoryId=memory_id, namespace=namespace
    )
    return [r for page in pages for r in page["memoryRecordSummaries"]]


def _payload(count):
    """``count`` short alternating user and assistant turns."""
    return [
        {"conversational": {
            "content": {"text": f"Turn {i}: the bakery on Elm Street opens at seven."},
            "role": "USER" if i % 2 == 0 else "ASSISTANT",
        }}
        for i in range(count)
    ]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData takes at most 100 payload items in one request: 101 short items are refused,
    and the same items less one are accepted and summarised into a long-term record.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_items_")[:48].replace("-", "_")
    memory_id = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        memoryStrategies=[{"summaryMemoryStrategy": {
            "name": "digest", "namespaceTemplates": ["/digest/{actorId}/{sessionId}"]}}],
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _memory_ready(control, memory_id)

    def ingest(count):
        return data.ingest_data(
            memoryId=memory_id,
            source={"inline": {"payload": _payload(count)}},
            contentTimestamp=datetime.now(timezone.utc),
            actorId="baker",
            sessionId="morning-session",
        )

    refused = _refusal(lambda: ingest(_MAX_ITEMS + 1))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value at 'source.inline.payload' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_MAX_ITEMS}",
    ), (
        f"{_MAX_ITEMS + 1} payload items answered {refused!r}"
    )

    accepted = ingest(_MAX_ITEMS)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"{_MAX_ITEMS} payload items answered {accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert accepted["sessionId"] == "morning-session", (
        f"IngestData echoed session {accepted['sessionId']!r}, expected 'morning-session'"
    )

    deadline = time.monotonic() + 420
    while not _records(data, memory_id, "/digest/baker/morning-session"):
        if time.monotonic() > deadline:
            raise AssertionError(f"the {_MAX_ITEMS}-item ingest reached no summary record in 420 s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
