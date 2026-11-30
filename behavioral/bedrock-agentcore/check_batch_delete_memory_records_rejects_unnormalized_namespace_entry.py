"""batch-delete-memory-records-rejects-unnormalized-namespace-entry."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-rejects-unnormalized-namespace-entry"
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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDeleteMemoryRecords refuses an entry whose namespace lacks the leading and trailing '/'
    with 400 at failedRecords and keeps the record; the normalized namespace then deletes it."""
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _own_memory(ctx, control)
    stamp = dt.datetime.now(dt.timezone.utc)
    seeded = _first_batch(lambda: data.batch_create_memory_records(memoryId=memory_id, records=[
        {"requestIdentifier": "held", "namespaces": [NAMESPACE], "content": {"text": "the kiln fires at noon"},
         "timestamp": stamp}]))
    assert seeded["failedRecords"] == [], f"seeding refused entries: {seeded['failedRecords']!r}"
    held = seeded["successfulRecords"][0]["memoryRecordId"]
    assert held.startswith("mem-") and 40 <= len(held) <= 50, (
        f"seeded memoryRecordId has shape len={len(held)}, prefix {held[:4]!r}"
    )
    bare = NAMESPACE.strip("/")

    answer = data.batch_delete_memory_records(memoryId=memory_id, records=[{"memoryRecordId": held, "namespace": bare}])
    assert answer["successfulRecords"] == [], f"successfulRecords {answer['successfulRecords']!r}, expected []"
    got = [(f["memoryRecordId"] == held, f["status"], f.get("errorCode"), f.get("errorMessage")) for f in answer["failedRecords"]]
    want = [(True, "FAILED", 400, f"namespace '{bare}' is not normalized. Use one leading and one trailing '/'.")]
    assert got == want, f"failedRecords {got!r}, expected {want!r}"
    kept = data.get_memory_record(memoryId=memory_id, memoryRecordId=held)["memoryRecord"]
    assert kept["content"]["text"] == "the kiln fires at noon", f"record text {kept['content']['text']!r}"
    assert kept["namespaces"] == [NAMESPACE], f"record namespaces {kept['namespaces']!r}, expected {[NAMESPACE]!r}"

    done = data.batch_delete_memory_records(memoryId=memory_id, records=[{"memoryRecordId": held, "namespace": NAMESPACE}])
    assert done["failedRecords"] == [], f"normalized namespace still refused: {done['failedRecords']!r}"
    assert [(r["memoryRecordId"] == held, r["status"]) for r in done["successfulRecords"]] == [(True, "SUCCEEDED")], (
        f"normalized delete statuses {[r['status'] for r in done['successfulRecords']]!r}"
    )
    code_msg = _refusal(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=held))
    assert code_msg == ("ResourceNotFoundException", "The memory record was not found"), (
        f"GetMemoryRecord after the delete answered {code_msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
