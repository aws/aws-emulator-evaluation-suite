"""retrieve-memory-records-top-k-not-max-results-sizes-the-one-page."""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-memory-records-top-k-not-max-results-sizes-the-one-page"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# Shapes the model declares for a memory id, an event id and a memory record id.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")

_RECORDS = 5
_PAGE = 2
_TOP = 3


def _memory_name(ctx) -> str:
    raw = ctx.unique_name("topkpage")
    return "".join(c for c in raw if c.isalnum())[:40]


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory once it is settled and wait until a read reports it gone."""
    deadline = time.monotonic() + 300
    requested = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "DELETING", "UPDATING") and not requested:
            try:
                control.delete_memory(memoryId=memory_id)
                requested = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        time.sleep(2)
    raise AssertionError(f"memory {memory_id} was still present 300 s after its delete")


def _await_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 300
    status = None
    while time.monotonic() < deadline:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status in ("ACTIVE", "FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"memory {memory_id} settled in status {status!r}, expected 'ACTIVE'"


def _store(data, memory_id, records):
    """BatchCreateMemoryRecords, retried only while a fresh memory says it is not ready."""
    token = str(uuid.uuid4())
    for attempt in range(8):
        try:
            return data.batch_create_memory_records(
                memoryId=memory_id, records=records, clientToken=token
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "not active" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"memory {memory_id} never accepted BatchCreateMemoryRecords")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """RetrieveMemoryRecords answers a search in one page of topK matches with no nextToken, even
    when maxResults is smaller, so a client that pages by maxResults sees no matches dropped.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned an id of shape {memory_id!r}"
    _await_active(control, memory_id)

    namespace = f"/search/{uuid.uuid4().hex[:12]}/"
    now = datetime.now(timezone.utc)
    stored = _store(
        data,
        memory_id,
        [
            {
                "requestIdentifier": f"search-item-{i}",
                "namespaces": [namespace],
                "content": {"text": f"The archive shelf {i} holds blue folders."},
                "timestamp": now,
            }
            for i in range(_RECORDS)
        ],
    )
    assert stored["failedRecords"] == [], f"the batch reported failures {stored['failedRecords']!r}"
    written = {r["memoryRecordId"] for r in stored["successfulRecords"]}
    malformed = sorted(r for r in written if not _RECORD_ID.fullmatch(r))
    assert not malformed, f"BatchCreateMemoryRecords returned record ids of shape {malformed!r}"
    assert len(written) == _RECORDS, f"the batch stored {len(written)} records, expected {_RECORDS}"

    def search(top_k: int, max_results: int):
        return data.retrieve_memory_records(
            memoryId=memory_id,
            namespace=namespace,
            searchCriteria={"searchQuery": "Which shelf holds blue folders?", "topK": top_k},
            maxResults=max_results,
        )

    # The search index fills after the write returns; wait until every record is searchable.
    deadline = time.monotonic() + 120
    while True:
        full = search(_RECORDS, 100)
        found = [s["memoryRecordId"] for s in full["memoryRecordSummaries"]]
        if set(found) == written or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(found) == sorted(written), (
        f"a topK={_RECORDS} search returned {sorted(found)!r}, expected {sorted(written)!r}"
    )

    whole = search(_RECORDS, _PAGE)
    ids = [s["memoryRecordId"] for s in whole["memoryRecordSummaries"]]
    assert len(ids) == len(set(ids)), f"the search repeated a match: {ids!r}"
    assert set(ids) == written, (
        f"topK={_RECORDS} with maxResults={_PAGE} returned {sorted(ids)!r}, expected all "
        f"{_RECORDS} stored records {sorted(written)!r}"
    )
    assert "nextToken" not in whole, (
        f"topK={_RECORDS} with maxResults={_PAGE} handed out a nextToken beside {len(ids)} matches"
    )

    narrow = search(_TOP, 1)
    top = [s["memoryRecordId"] for s in narrow["memoryRecordSummaries"]]
    assert len(top) == _TOP and len(set(top)) == _TOP, (
        f"topK={_TOP} with maxResults=1 returned {len(top)} matches {top!r}, expected {_TOP}"
    )
    assert set(top) <= written, f"topK={_TOP} returned records not stored here: {sorted(top)!r}"
    assert "nextToken" not in narrow, (
        f"topK={_TOP} with maxResults=1 handed out a nextToken beside {len(top)} matches"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
