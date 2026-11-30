"""batch-delete-memory-records-rejects-every-unknown-record-and-still-answers."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-rejects-every-unknown-record-and-still-answers"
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
    """A BatchDeleteMemoryRecords request whose every entry names no record still answers, with no
    successfulRecords and each entry at failedRecords with 404, and deletes nothing."""
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _own_memory(ctx, control)
    stamp = dt.datetime.now(dt.timezone.utc)
    seeded = _first_batch(lambda: data.batch_create_memory_records(memoryId=memory_id, records=[
        {"requestIdentifier": "survivor", "namespaces": [NAMESPACE], "content": {"text": "the ferry leaves at dawn"},
         "timestamp": stamp}]))
    assert seeded["failedRecords"] == [], f"seeding refused entries: {seeded['failedRecords']!r}"
    survivor = seeded["successfulRecords"][0]["memoryRecordId"]
    assert survivor.startswith("mem-") and 40 <= len(survivor) <= 50, (
        f"seeded memoryRecordId has shape len={len(survivor)}, prefix {survivor[:4]!r}"
    )
    unknown = ["mem-" + "3" * 40, "mem-" + "5" * 40]

    answer = data.batch_delete_memory_records(memoryId=memory_id, records=[{"memoryRecordId": u} for u in unknown])
    assert answer["successfulRecords"] == [], f"successfulRecords {answer['successfulRecords']!r}, expected []"
    got = sorted((f["memoryRecordId"], f["status"], f.get("errorCode"), f.get("errorMessage")) for f in answer["failedRecords"])
    want = sorted((u, "FAILED", 404, "Memory record not found") for u in unknown)
    assert got == want, f"failedRecords {got!r}, expected {want!r}"

    still = data.get_memory_record(memoryId=memory_id, memoryRecordId=survivor)["memoryRecord"]["content"]["text"]
    assert still == "the ferry leaves at dawn", f"surviving record text {still!r}"

    # An entry naming the existing record is deleted, and a repeat then fails the same way.
    gone = data.batch_delete_memory_records(memoryId=memory_id, records=[{"memoryRecordId": survivor}])
    assert gone["failedRecords"] == [], f"delete of an existing record refused: {gone['failedRecords']!r}"
    assert [(r["memoryRecordId"] == survivor, r["status"]) for r in gone["successfulRecords"]] == [(True, "SUCCEEDED")], (
        f"delete of an existing record answered statuses {[r['status'] for r in gone['successfulRecords']]!r}"
    )
    code_msg = _refusal(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=survivor))
    assert code_msg == ("ResourceNotFoundException", "The memory record was not found"), (
        f"GetMemoryRecord after the delete answered {code_msg!r}"
    )
    repeat = data.batch_delete_memory_records(memoryId=memory_id, records=[{"memoryRecordId": survivor}])
    assert repeat["successfulRecords"] == [], f"repeat delete reported success: {repeat['successfulRecords']!r}"
    got = [(f["memoryRecordId"] == survivor, f.get("errorCode"), f.get("errorMessage")) for f in repeat["failedRecords"]]
    assert got == [(True, 404, "Memory record not found")], f"repeat delete failedRecords {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
