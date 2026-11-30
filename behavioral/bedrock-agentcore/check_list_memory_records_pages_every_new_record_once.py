"""list-memory-records-pages-every-new-record-once."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-pages-every-new-record-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_NAMESPACE = "/paging/ledger"
_MEMORY_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_RECORD_ID = re.compile(r"^mem-[a-zA-Z0-9-_]*$")
_FACTS = (
    "The quarterly report is due on the fifth.",
    "The staging cluster runs in a single zone.",
    "Invoices are archived after ninety days.",
)


def _memory_name(ctx) -> str:
    return ctx.unique_name("sim2real_lmrpage").replace("-", "_")[:48]


def _assert_memory_id(memory_id: str) -> None:
    assert len(memory_id) >= 12 and _MEMORY_ID.match(memory_id), (
        f"CreateMemory returned an id of length {len(memory_id)} outside the MemoryId pattern"
    )


def _assert_record_id(record_id: str) -> None:
    assert 40 <= len(record_id) <= 50 and _RECORD_ID.match(record_id), (
        f"a memoryRecordId of length {len(record_id)} is outside the MemoryRecordId shape"
    )


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory and wait until GetMemory no longer finds it."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 240.0
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory {memory_id!r} still readable 240 s after DeleteMemory")
        time.sleep(2.0)


def _await_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 300.0
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"memory left CREATING for {status!r}, expected ACTIVE"
        if time.monotonic() > deadline:
            raise AssertionError("memory still CREATING after 300 s")
        time.sleep(2.0)


def _write_records(data, memory_id: str) -> list[str]:
    """BatchCreateMemoryRecords once the data plane accepts writes for the new memory."""
    now = _dt.datetime.now(_dt.timezone.utc)
    records = [
        {
            "requestIdentifier": f"fact{i}",
            "namespaces": [_NAMESPACE],
            "content": {"text": text},
            "timestamp": now,
        }
        for i, text in enumerate(_FACTS)
    ]
    delay = 1.0
    for attempt in range(8):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=records)
            break
        except ClientError as exc:
            # A just-ACTIVE memory can still refuse writes as not active for a short while.
            if "not active" not in exc.response["Error"].get("Message", "") or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    assert out["failedRecords"] == [], f"records were refused: {out['failedRecords']!r}"
    ids = [r["memoryRecordId"] for r in out["successfulRecords"]]
    for record_id in ids:
        _assert_record_id(record_id)
    assert len(ids) == len(_FACTS), f"expected {len(_FACTS)} created records, got {len(ids)}"
    return ids


def _list_all(data, memory_id: str) -> set[str]:
    seen: set[str] = set()
    token = None
    for _ in range(20):
        kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = data.list_memory_records(**kwargs)
        seen.update(r["memoryRecordId"] for r in page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError("ListMemoryRecords was still issuing tokens after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Records written moments before are listed by ListMemoryRecords, and paging them one per
    page with nextToken returns each exactly once until a page carries no token.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=3, tags={"sim2real": CHECK}
    )
    memory_id = created["memory"]["id"]
    _assert_memory_id(memory_id)
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _await_active(control, memory_id)

    written = _write_records(data, memory_id)
    want = set(written)

    deadline = time.monotonic() + 120.0
    while True:
        listed = _list_all(data, memory_id)
        if want <= listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(want - listed)} of {len(want)} new records never appeared in "
                f"ListMemoryRecords; it listed {len(listed)}"
            )
        time.sleep(2.0)
    assert listed == want, (
        f"the namespace lists {len(listed)} records, {len(listed - want)} of them never written"
    )

    paged: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(10):
        kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = data.list_memory_records(**kwargs)
        sizes.append(len(page["memoryRecordSummaries"]))
        paged.extend(r["memoryRecordId"] for r in page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"still issuing tokens after 10 pages of one; page sizes {sizes!r}")

    assert max(sizes) == 1, f"maxResults=1 pages held {sizes!r} records"
    assert len(paged) == len(set(paged)), (
        f"a record was repeated across pages: {len(paged)} entries, {len(set(paged))} distinct"
    )
    assert set(paged) == want, (
        f"paging returned {len(set(paged) & want)} of {len(want)} records and "
        f"{len(set(paged) - want)} unknown ones"
    )

    texts = set()
    for record_id in written:
        got = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)
        texts.add(got["memoryRecord"]["content"]["text"])
    assert texts == set(_FACTS), f"the listed records hold {sorted(texts)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
