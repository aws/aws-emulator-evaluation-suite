"""ingest-data-combined-payload-reaching-100-kib-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ingest-data-combined-payload-reaching-100-kib-rejected'
GROUP = 'memory-ingest'
SERVICES = ['bedrock-agentcore']

_LIMIT = 100 * 1024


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


def _active_memory(ctx, control):
    name = ctx.unique_name("sim2real_ingest_")[:48].replace("-", "_")
    memory = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        memoryStrategies=[{"semanticMemoryStrategy": {
            "name": "facts", "namespaceTemplates": ["/facts/{actorId}"]}}],
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    deadline = time.monotonic() + 300
    status = memory.get("status")
    while status != "ACTIVE":
        if status == "FAILED":
            raise AssertionError(f"memory reached FAILED: {memory.get('failureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"memory not ACTIVE after 300 s, last status {status!r}")
        time.sleep(2)
        memory = control.get_memory(memoryId=memory_id)["memory"]
        status = memory["status"]
    return memory_id


_SENTENCE = "The parcel for order seven ships from the north depot on Tuesday. "


def _item(role, n):
    """A conversational item whose text is exactly ``n`` ASCII bytes."""
    text = (_SENTENCE * (n // len(_SENTENCE) + 1))[:n]
    return {"conversational": {"content": {"text": text}, "role": role}}


def _records(data, memory_id, namespace):
    pages = data.get_paginator("list_memory_records").paginate(
        memoryId=memory_id, namespace=namespace
    )
    return [r["memoryRecordId"] for page in pages for r in page["memoryRecordSummaries"]]


def _first_records(data, memory_id, namespace, timeout_s=420.0):
    """(seconds, ids) until the namespace first lists a record; raises at the deadline."""
    start = time.monotonic()
    while True:
        found = _records(data, memory_id, namespace)
        if found:
            return time.monotonic() - start, found
        if time.monotonic() - start > timeout_s:
            raise AssertionError(f"no record reached {namespace!r} within {timeout_s} s")
        time.sleep(2)


_QUERY = "Which depot does the parcel for order seven ship from?"


def _retrieved(data, memory_id, namespace):
    found = data.retrieve_memory_records(
        memoryId=memory_id, namespace=namespace, searchCriteria={"searchQuery": _QUERY}
    )
    return [r["memoryRecordId"] for r in found["memoryRecordSummaries"]]


def _first_retrieved(data, memory_id, namespace, timeout_s=180.0):
    """Ids semantic search first returns for the namespace; raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        found = _retrieved(data, memory_id, namespace)
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"semantic search found nothing in {namespace!r} within {timeout_s} s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData counts each item's text plus 4 bytes and must stay under 102400 bytes in all:
    a request counting 102399 is ingested into records, one counting 102400 is refused unprocessed.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-ingest-data.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)

    def ingest(actor, payload):
        return data.ingest_data(
            memoryId=memory_id,
            source={"inline": {"payload": payload}},
            contentTimestamp=datetime.now(timezone.utc),
            actorId=actor,
            sessionId=f"{actor}-session",
        )

    # Every item counts its text plus a fixed 4 bytes, whatever its role; each item stays far
    # under the 100000-character per-item text bound, so only the combined total is at issue.
    roles = ("USER", "ASSISTANT", "TOOL")
    text = _LIMIT - 4 * len(roles)
    sizes = [text // 3, text // 3, text - 2 * (text // 3)]
    reaching = [_item(role, n) for role, n in zip(roles, sizes)]
    below = reaching[:2] + [_item("TOOL", sizes[2] - 1)]

    refused = _refusal(lambda: ingest("reaching-actor", reaching))
    assert refused == (
        "ValidationException",
        f"Payload size of {_LIMIT} bytes exceeds the maximum allowed size of {_LIMIT} bytes",
    ), f"a request counting exactly {_LIMIT} bytes answered {refused!r}"

    accepted = ingest("below-actor", below)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"a request counting {_LIMIT - 1} bytes answered "
        f"{accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert accepted["sessionId"] == "below-actor-session", (
        f"IngestData echoed session {accepted['sessionId']!r}, expected 'below-actor-session'"
    )

    latency, kept = _first_records(data, memory_id, "/facts/below-actor")
    assert kept, "the accepted ingest produced no long-term record"

    # Extraction is asynchronous and IngestData leaves no event, session or job to read, so the
    # refused request's absence is held for three times the accepted twin's measured extraction
    # latency on the same memory: a slower target still extracts the twin inside the window.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    stray = []
    while not stray and time.monotonic() < deadline:
        stray = _records(data, memory_id, "/facts/reaching-actor")
        time.sleep(2)
    assert stray == [], (
        f"the refused request still produced {len(stray)} record(s) within {window:.0f} s"
    )

    # Semantic search is a second read path: it finds the twin's fact, and none for the refused one.
    _first_retrieved(data, memory_id, "/facts/below-actor")
    hits = _retrieved(data, memory_id, "/facts/reaching-actor")
    assert hits == [], f"semantic search found {len(hits)} record(s) of the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
