"""ingest-data-payload-over-100-items-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-payload-over-100-items-rejected"
GROUP = "memory-ingest-limits"
SERVICES = ["bedrock-agentcore"]

_ACCEPTED_ACTOR = "within-limit-actor"
_REFUSED_ACTOR = "over-limit-actor"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _payload(count: int, topic: str) -> dict:
    """``count`` distinct conversational facts about ``topic``."""
    items = [
        {
            "conversational": {
                "content": {"text": f"I keep my {topic} number {n} in drawer {n % 7} of the oak desk."},
                "role": "USER",
            }
        }
        for n in range(count)
    ]
    return {"inline": {"payload": items}}


def _delete_memory(control, memory_id: str) -> None:
    """Delete once the memory has left CREATING; only its own not-found means it is gone."""
    for _ in range(20):
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETING":
            return
        if status != "CREATING":
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            return
        time.sleep(2)
    raise AssertionError(f"memory stayed CREATING; delete was never sent (last status {status!r})")


def _records(data, memory_id: str, namespace: str) -> list:
    pages = data.get_paginator("list_memory_records").paginate(memoryId=memory_id, namespace=namespace)
    return [r for page in pages for r in page["memoryRecordSummaries"]]


def _poll(ctx, read, done, cap_s: float):
    """Re-read until ``done(value)`` or a deadline of ``cap_s`` within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (cap_s if left is None else max(10.0, min(cap_s, left - 45.0)))
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData refuses a request of 101 payload items as a whole, so none of them is extracted,
    while 100 items, the fixed per-request maximum, are accepted and become long-term records.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_ingest_count").replace("-", "_")[:48]
    memory = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        memoryStrategies=[
            {"semanticMemoryStrategy": {"name": "desk_facts", "namespaceTemplates": ["/desk/{actorId}"]}}
        ],
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _delete_memory(control, mid))

    status = memory["status"]
    if status == "CREATING":
        status = _poll(
            ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
            lambda s: s != "CREATING", 180.0,
        )
    assert status == "ACTIVE", f"memory ended in status {status!r}, expected ACTIVE"

    now = datetime.now(timezone.utc)
    accepted = data.ingest_data(
        memoryId=memory_id,
        source=_payload(100, "locker"),
        contentTimestamp=now,
        actorId=_ACCEPTED_ACTOR,
        sessionId="within-limit-session",
    )
    assert accepted["sessionId"] == "within-limit-session", (
        f"IngestData of 100 items echoed sessionId {accepted['sessionId']!r}"
    )

    got = _refusal(
        lambda: data.ingest_data(
            memoryId=memory_id,
            source=_payload(101, "parcel"),
            contentTimestamp=now,
            actorId=_REFUSED_ACTOR,
            sessionId="over-limit-session",
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'source.inline.payload' failed to satisfy "
        "constraint: Member must have length less than or equal to 100",
    ), f"IngestData of 101 items answered {got!r}"

    # Extraction runs asynchronously: wait for the accepted request's records, then the refused
    # request's actor, ingested at the same instant, must still have none.
    kept = _poll(ctx, lambda: _records(data, memory_id, f"/desk/{_ACCEPTED_ACTOR}"), bool, 240.0)
    assert kept, "the 100-item request was accepted but no long-term record was ever extracted from it"

    for _ in range(5):
        leaked = _records(data, memory_id, f"/desk/{_REFUSED_ACTOR}")
        assert leaked == [], (
            f"{len(leaked)} record(s) were extracted from the refused 101-item request: {leaked!r}"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
