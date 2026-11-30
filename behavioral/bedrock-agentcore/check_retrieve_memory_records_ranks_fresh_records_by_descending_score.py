"""retrieve-memory-records-ranks-fresh-records-by-descending-score."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-memory-records-ranks-fresh-records-by-descending-score"
GROUP = "ordering"
SERVICES = ["bedrock-agentcore"]

_FACTS = {
    "harbor": "The lighthouse keeper on the northern harbor paints the railings bright orange every spring.",
    "taxes": "Quarterly estimated tax payments are due on the fifteenth day after each quarter ends.",
    "garden": "Tomato seedlings need at least eight hours of direct sunlight to grow strong stems.",
}
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_RECORD_ID = re.compile(r"mem-[a-zA-Z0-9-_]{36,46}")


def _memory_gone(control, memory_id: str) -> None:
    """Delete the memory once out of a transition and wait until GetMemory no longer finds it."""
    deadline = time.monotonic() + 300.0
    sent = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING"):
            control.delete_memory(memoryId=memory_id)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory teardown stopped at status {status!r}")
        time.sleep(2.0)


def _ready_memory(ctx, control) -> str:
    name = "simparityrank" + "".join(c for c in ctx.unique_name("r") if c.isalnum())[:30]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda: _memory_gone(control, memory_id))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned id {memory_id!r}, not in the model's form"
    deadline = time.monotonic() + 240.0
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return memory_id
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"memory settled at {status!r}, expected 'ACTIVE'")
        time.sleep(2.0)


def _store(data, memory_id: str, namespace: str) -> dict:
    """Write every fact in one batch; the first write may precede the data plane's readiness."""
    now = dt.datetime.now(dt.timezone.utc)
    records = [
        {"requestIdentifier": key, "namespaces": [namespace], "content": {"text": text}, "timestamp": now}
        for key, text in _FACTS.items()
    ]
    delay = 2.0
    for attempt in range(10):
        try:
            return data.batch_create_memory_records(memoryId=memory_id, records=records)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("BatchCreateMemoryRecords never accepted the batch")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """RetrieveMemoryRecords finds records written moments before and returns them by descending
    relevance score, with the record whose text is the query ranked first and scored above every
    other record.
    """
    data = ctx.client("bedrock-agentcore")
    control = ctx.client("bedrock-agentcore-control")

    memory_id = _ready_memory(ctx, control)
    namespace = "/ranking/" + "".join(c for c in ctx.unique_name("n") if c.isalnum())[-12:]

    written = _store(data, memory_id, namespace)
    assert written["failedRecords"] == [], f"some records were refused: {written['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in written["successfulRecords"]}
    assert set(ids) == set(_FACTS), f"successfulRecords echoed {sorted(ids)!r}, expected {sorted(_FACTS)!r}"
    malformed = {key: rid for key, rid in ids.items() if not _RECORD_ID.fullmatch(rid)}
    assert not malformed, f"memoryRecordIds outside the model's form (mem-, 40 to 50 characters): {malformed!r}"
    assert len(set(ids.values())) == len(_FACTS), f"BatchCreateMemoryRecords reused a memoryRecordId: {ids!r}"

    query = _FACTS["harbor"]
    deadline = time.monotonic() + 120.0
    while True:
        hits = data.retrieve_memory_records(
            memoryId=memory_id, namespace=namespace, searchCriteria={"searchQuery": query, "topK": 10}
        )["memoryRecordSummaries"]
        found = {h["memoryRecordId"] for h in hits}
        if set(ids.values()) <= found or time.monotonic() > deadline:
            break
        time.sleep(2.0)

    assert found == set(ids.values()), (
        f"RetrieveMemoryRecords returned ids {sorted(found)!r}, expected exactly the 3 written "
        f"{sorted(ids.values())!r}"
    )
    scores = [h["score"] for h in hits]
    assert scores == sorted(scores, reverse=True), f"results are not in descending score order: {scores!r}"
    assert scores[0] > max(scores[1:]), f"the top score does not exceed every other score: {scores!r}"
    assert hits[0]["memoryRecordId"] == ids["harbor"], (
        f"the record matching the query verbatim ranked at position "
        f"{[h['memoryRecordId'] for h in hits].index(ids['harbor'])}, expected first; scores {scores!r}"
    )
    assert hits[0]["content"]["text"] == query, (
        f"the top hit's content is {hits[0]['content']!r}, expected the stored text {query!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
