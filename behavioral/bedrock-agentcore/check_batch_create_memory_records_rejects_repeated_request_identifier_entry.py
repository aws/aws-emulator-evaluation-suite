"""batch-create-memory-records-rejects-repeated-request-identifier-entry."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-rejects-repeated-request-identifier-entry"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

NAMESPACE = "/ledger/"

def _wait_active(control, memory_id: str, *, budget_s: float = 420.0) -> None:
    """Poll GetMemory until the memory is ACTIVE; a FAILED memory stops the check at once."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        assert status != "FAILED", "memory settled on 'FAILED', expected 'ACTIVE'"
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {status!r} after {budget_s}s, expected 'ACTIVE'")
        time.sleep(2.0)


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory and wait until GetMemory no longer finds it."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 300.0
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("memory still present 300s after DeleteMemory")
        time.sleep(2.0)


def _own_memory(ctx, control) -> str:
    """A memory with no strategies, owned and torn down by this check; returns its id."""
    name = ctx.unique_name().replace("-", "_")
    created = control.create_memory(
        name=name,
        description="batch record entries",
        eventExpiryDuration=7,
        tags={"check": CHECK},
    )["memory"]
    memory_id = created["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    _wait_active(control, memory_id)
    return memory_id


def _first_batch(fn):
    """Run the first write to a new memory, retrying only while it reports itself not yet active."""
    delay = 1.0
    attempt = 0
    while True:
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            attempt += 1
            if err["Code"] != "ValidationException" or "active" not in err.get("Message", "").lower():
                raise
            if attempt >= 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _listing(data, memory_id: str, namespace: str) -> dict:
    """Every record in ``namespace`` as {memoryRecordId: text}, across all pages."""
    found = {}
    kwargs = {"memoryId": memory_id, "namespace": namespace}
    while True:
        page = data.list_memory_records(**kwargs)
        for summary in page["memoryRecordSummaries"]:
            found[summary["memoryRecordId"]] = summary["content"]["text"]
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _listed_until(data, memory_id: str, namespace: str, want: set, *, budget_s: float = 60.0) -> dict:
    """Poll ListMemoryRecords until every id in ``want`` is listed; return that listing."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _listing(data, memory_id, namespace)
        if want <= set(listed):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListMemoryRecords lists {len(listed)} record(s), still missing {len(want - set(listed))} of {len(want)}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchCreateMemoryRecords refuses a second entry reusing a requestIdentifier of the same
    request with 409 at failedRecords and stores exactly one record for that identifier."""
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _own_memory(ctx, control)
    stamp = dt.datetime.now(dt.timezone.utc)
    texts = ["the lighthouse keeper prefers tea", "the lighthouse keeper prefers coffee"]
    entries = [{"requestIdentifier": "shared-id", "namespaces": [NAMESPACE], "content": {"text": t},
                "timestamp": stamp} for t in texts]
    answer = _first_batch(lambda: data.batch_create_memory_records(memoryId=memory_id, records=entries))

    ok = answer["successfulRecords"]
    assert len(ok) == 1, f"expected exactly 1 accepted entry, got {len(ok)}: {ok!r}"
    assert (ok[0]["requestIdentifier"], ok[0]["status"]) == ("shared-id", "SUCCEEDED"), f"accepted entry {ok[0]!r}"
    stored_id = ok[0]["memoryRecordId"]
    assert stored_id.startswith("mem-") and 40 <= len(stored_id) <= 50, (
        f"accepted entry memoryRecordId has shape len={len(stored_id)}, prefix {stored_id[:4]!r}"
    )
    failed = answer["failedRecords"]
    assert len(failed) == 1, f"expected exactly 1 refused entry, got {len(failed)}: {failed!r}"
    got = (failed[0].get("requestIdentifier"), failed[0]["status"], failed[0].get("errorCode"), failed[0].get("errorMessage"))
    want = ("shared-id", "FAILED", 409, "Duplicate request identifier: shared-id")
    assert got == want, f"refused entry answered {got!r}, expected {want!r}"

    # One record for the identifier, holding one of the two texts sent.
    listed = _listed_until(data, memory_id, NAMESPACE, {stored_id})
    assert list(listed) == [stored_id], f"namespace lists {len(listed)} record(s), expected 1"
    assert listed[stored_id] in texts, f"stored text {listed[stored_id]!r} is neither text sent"

    # The refused entry under its own identifier is accepted, beside the first record.
    other = next(t for t in texts if t != listed[stored_id])
    retry = data.batch_create_memory_records(memoryId=memory_id, records=[
        {"requestIdentifier": "distinct-id", "namespaces": [NAMESPACE], "content": {"text": other}, "timestamp": stamp}])
    assert retry["failedRecords"] == [], f"distinct identifier still refused: {retry['failedRecords']!r}"
    assert [r["requestIdentifier"] for r in retry["successfulRecords"]] == ["distinct-id"], (
        f"distinct identifier answered {retry['successfulRecords']!r}"
    )
    second_id = retry["successfulRecords"][0]["memoryRecordId"]
    assert second_id.startswith("mem-") and 40 <= len(second_id) <= 50, (
        f"distinct entry memoryRecordId has shape len={len(second_id)}, prefix {second_id[:4]!r}"
    )
    assert second_id != stored_id, "the second record reused the first record's id"
    listed = _listed_until(data, memory_id, NAMESPACE, {stored_id, second_id})
    assert sorted(listed.values()) == sorted(texts), f"namespace texts {sorted(listed.values())!r}, expected {sorted(texts)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
