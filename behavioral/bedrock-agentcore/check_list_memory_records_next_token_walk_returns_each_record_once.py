"""list-memory-records-next-token-walk-returns-each-record-once."""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-next-token-walk-returns-each-record-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# Shapes the model declares for a memory id, an event id and a memory record id.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")

_RECORDS = 5
_PAGE = 2


def _memory_name(ctx) -> str:
    raw = ctx.unique_name("pagedrecords")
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
    """Walking ListMemoryRecords by each page's nextToken yields every record of a namespace
    exactly once, the set the unpaged listing holds, and the last page carries no nextToken.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned an id of shape {memory_id!r}"
    _await_active(control, memory_id)

    namespace = f"/pager/{uuid.uuid4().hex[:12]}/"
    now = datetime.now(timezone.utc)
    stored = _store(
        data,
        memory_id,
        [
            {
                "requestIdentifier": f"page-item-{i}",
                "namespaces": [namespace],
                "content": {"text": f"The pager fact number {i} is kept."},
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

    deadline = time.monotonic() + 90
    while True:
        whole = data.list_memory_records(memoryId=memory_id, namespace=namespace, maxResults=100)
        unpaged = [s["memoryRecordId"] for s in whole["memoryRecordSummaries"]]
        if set(unpaged) == written or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(written), (
        f"the unpaged listing holds {sorted(unpaged)!r}, expected the stored {sorted(written)!r}"
    )

    walked: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(10):
        kwargs = {"memoryId": memory_id, "namespace": namespace, "maxResults": _PAGE}
        if token:
            kwargs["nextToken"] = token
        page = data.list_memory_records(**kwargs)
        ids = [s["memoryRecordId"] for s in page["memoryRecordSummaries"]]
        sizes.append(len(ids))
        assert len(ids) <= _PAGE, f"a page of maxResults={_PAGE} held {len(ids)} records"
        walked.extend(ids)
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"the walk was still handing out tokens after 10 pages: {sizes!r}")

    assert len(walked) == len(set(walked)), f"the walk repeated a record: {walked!r}"
    assert set(walked) == written, (
        f"the walk by nextToken returned {sorted(walked)!r}, expected {sorted(written)!r}"
    )
    assert len(sizes) >= -(-_RECORDS // _PAGE), (
        f"{_RECORDS} records at {_PAGE} per page came back in only {len(sizes)} pages: {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
