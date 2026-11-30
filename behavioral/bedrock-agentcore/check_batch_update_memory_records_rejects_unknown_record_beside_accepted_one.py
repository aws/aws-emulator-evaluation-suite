"""batch-update-memory-records-rejects-unknown-record-beside-accepted-one."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-rejects-unknown-record-beside-accepted-one"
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


def _text_until(data, memory_id: str, record_id: str, want: str, *, budget_s: float = 60.0) -> str:
    """Poll GetMemoryRecord until the record's text equals ``want``; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        text = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]["content"]["text"]
        if text == want:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"GetMemoryRecord text is {text!r}, expected {want!r}")
        time.sleep(2.0)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchUpdateMemoryRecords answers an entry naming no record with 404 at failedRecords, keyed by
    its memoryRecordId, while the sibling entry's new content is stored and other records keep theirs."""
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _own_memory(ctx, control)
    stamp = dt.datetime.now(dt.timezone.utc)
    seeded = _first_batch(lambda: data.batch_create_memory_records(memoryId=memory_id, records=[
        {"requestIdentifier": "target", "namespaces": [NAMESPACE], "content": {"text": "the gate code is four digits"},
         "timestamp": stamp},
        {"requestIdentifier": "bystander", "namespaces": [NAMESPACE], "content": {"text": "the garden faces north"},
         "timestamp": stamp},
    ]))
    assert seeded["failedRecords"] == [], f"seeding refused entries: {seeded['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in seeded["successfulRecords"]}
    assert sorted(ids) == ["bystander", "target"], f"seeded identifiers {sorted(ids)!r}"
    target, bystander = ids["target"], ids["bystander"]
    for minted in (target, bystander):
        assert minted.startswith("mem-") and 40 <= len(minted) <= 50, (
            f"seeded memoryRecordId has shape len={len(minted)}, prefix {minted[:4]!r}"
        )
    unknown = "mem-" + "7" * 40

    answer = data.batch_update_memory_records(memoryId=memory_id, records=[
        {"memoryRecordId": target, "timestamp": stamp, "content": {"text": "the gate code is six digits"}},
        {"memoryRecordId": unknown, "timestamp": stamp, "content": {"text": "nothing holds this id"}},
    ])
    ok = answer["successfulRecords"]
    assert [(r["memoryRecordId"] == target, r["status"]) for r in ok] == [(True, "SUCCEEDED")], (
        f"successfulRecords {len(ok)} entry(ies), statuses {[r['status'] for r in ok]!r}, expected the one existing record"
    )
    failed = answer["failedRecords"]
    assert len(failed) == 1, f"expected 1 failedRecords entry, got {len(failed)}: {failed!r}"
    got = (failed[0]["memoryRecordId"], failed[0]["status"], failed[0].get("errorCode"), failed[0].get("errorMessage"))
    want = (unknown, "FAILED", 404, "Memory record not found")
    assert got == want, f"unknown entry answered {got!r}, expected {want!r}"

    _text_until(data, memory_id, target, "the gate code is six digits")
    untouched = data.get_memory_record(memoryId=memory_id, memoryRecordId=bystander)["memoryRecord"]["content"]["text"]
    assert untouched == "the garden faces north", f"bystander text changed to {untouched!r}"
    # The refused entry created nothing under the id it named.
    code_msg = _refusal(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=unknown))
    assert code_msg == ("ResourceNotFoundException", "The memory record was not found"), (
        f"GetMemoryRecord on the refused id answered {code_msg!r}"
    )

    # The same content sent to an existing id is accepted; an entry answered 409 asks to be retried.
    for attempt in range(6):
        redirected = data.batch_update_memory_records(memoryId=memory_id, records=[
            {"memoryRecordId": bystander, "timestamp": stamp, "content": {"text": "nothing holds this id"}}])
        if [f.get("errorCode") for f in redirected["failedRecords"]] != [409]:
            break
        time.sleep(2.0 * (attempt + 1))
    assert redirected["failedRecords"] == [], f"update of an existing id refused: {redirected['failedRecords']!r}"
    _text_until(data, memory_id, bystander, "nothing holds this id")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
