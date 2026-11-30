"""batch-delete-memory-records-refuses-missing-ids-by-id."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-refuses-missing-ids-by-id"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_MEMORY_ACTIVE_TIMEOUT_S = 300
_MEMORY_GONE_TIMEOUT_S = 600
_NAMESPACE = "/orders/ledger"
# A minted memory record id is "mem-" followed by a lowercase UUID.
_RECORD_ID_RE = re.compile(r"mem-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _memory_gone(control, memory_id: str, timeout_s: float = _MEMORY_GONE_TIMEOUT_S) -> None:
    """Delete the memory and wait until GetMemory no longer finds it."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present after {timeout_s}s, status {status!r}")
        time.sleep(2)


def _new_memory(ctx, control) -> str:
    name = "sim2real_" + uuid.uuid4().hex[:24]
    memory = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _memory_gone(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[A-Za-z0-9]{10}", memory_id), (
        f"memory id is not the name plus a 10-character suffix: {len(memory_id)} chars"
    )
    deadline = time.monotonic() + _MEMORY_ACTIVE_TIMEOUT_S
    status = memory["status"]
    while status != "ACTIVE":
        assert status == "CREATING", f"memory left CREATING for {status!r}, expected ACTIVE"
        assert time.monotonic() < deadline, f"memory still {status!r} after the wait"
        time.sleep(2)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    return memory_id


def _create_records(data, memory_id: str, texts: list[str]) -> list[str]:
    """Write one record per text and return the ids in request order."""
    now = dt.datetime.now(dt.timezone.utc)
    records = [
        {
            "requestIdentifier": f"ledger-{i}",
            "namespaces": [_NAMESPACE],
            "content": {"text": text},
            "timestamp": now,
        }
        for i, text in enumerate(texts)
    ]
    # A memory that has just turned ACTIVE can briefly refuse data-plane writes.
    for attempt in range(10):
        try:
            resp = data.batch_create_memory_records(memoryId=memory_id, records=records)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "ResourceNotFoundException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    assert resp["failedRecords"] == [], f"setup records refused: {resp['failedRecords']!r}"
    by_request = {r["requestIdentifier"]: r["memoryRecordId"] for r in resp["successfulRecords"]}
    assert sorted(by_request) == [f"ledger-{i}" for i in range(len(texts))], (
        f"expected one id per setup record, got requestIdentifiers {sorted(by_request)!r}"
    )
    misshapen = sorted(k for k, v in by_request.items() if not _RECORD_ID_RE.fullmatch(v))
    assert misshapen == [], f"minted record ids not shaped mem-<uuid> for {misshapen!r}"
    return [by_request[f"ledger-{i}"] for i in range(len(texts))]


def _read_after_delete(data, memory_id: str, record_id: str, timeout_s: float = 60):
    """(code, message) GetMemoryRecord raises once the record is gone; still readable raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        assert time.monotonic() < deadline, f"a deleted record was still readable after {timeout_s}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDeleteMemoryRecords refuses each unknown record id in failedRecords under that id,
    keeps it out of successfulRecords, still deletes the known one and leaves the rest intact.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)
    doomed, kept = _create_records(data, memory_id, ["invoice 1001 paid", "invoice 1002 open"])

    # Well-formed ids that nothing minted: unknown, not malformed.
    missing_a = f"mem-{uuid.uuid4()}"
    missing_b = f"mem-{uuid.uuid4()}"
    resp = data.batch_delete_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": missing_a},
            {"memoryRecordId": doomed},
            {"memoryRecordId": missing_b},
        ],
    )
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"expected the batch itself to answer 200, got {status}"

    succeeded = resp["successfulRecords"]
    assert [r["memoryRecordId"] == doomed for r in succeeded] == [True], (
        f"expected exactly the known record in successfulRecords, got {len(succeeded)} entries"
    )
    assert succeeded[0]["status"] == "SUCCEEDED", f"expected SUCCEEDED, got {succeeded[0]['status']!r}"

    failed = {r["memoryRecordId"]: r for r in resp["failedRecords"]}
    assert len(resp["failedRecords"]) == 2 and set(failed) == {missing_a, missing_b}, (
        f"expected the two unknown ids in failedRecords, got {len(resp['failedRecords'])} entries"
    )
    for rid, entry in failed.items():
        outcome = (entry["status"], entry.get("errorCode"), entry.get("errorMessage"))
        assert outcome == ("FAILED", 404, "Memory record not found"), (
            f"expected FAILED/404/'Memory record not found' for an unknown id, got {outcome!r}"
        )

    # The accepted entry took effect; the record beside it is untouched.
    first_gone = _read_after_delete(data, memory_id, doomed)
    assert first_gone == ("ResourceNotFoundException", "The memory record was not found"), (
        f"expected the accepted delete to take effect, got {first_gone!r}"
    )
    got = data.get_memory_record(memoryId=memory_id, memoryRecordId=kept)["memoryRecord"]
    assert got["content"]["text"] == "invoice 1002 open", (
        f"the record outside the batch changed: {got['content']['text']!r}"
    )

    # A second delete of the now-dead id is refused the same way as an id that never existed.
    again = data.batch_delete_memory_records(
        memoryId=memory_id, records=[{"memoryRecordId": doomed}, {"memoryRecordId": kept}]
    )
    assert [r["memoryRecordId"] for r in again["successfulRecords"]] == [kept], (
        f"expected only the live record to delete, got {len(again['successfulRecords'])} successes"
    )
    dead = [(r["memoryRecordId"] == doomed, r["status"], r.get("errorCode"), r.get("errorMessage"))
            for r in again["failedRecords"]]
    assert dead == [(True, "FAILED", 404, "Memory record not found")], (
        f"expected the dead id refused 404 'Memory record not found', got {dead!r}"
    )
    gone = _read_after_delete(data, memory_id, kept)
    assert gone == ("ResourceNotFoundException", "The memory record was not found"), (
        f"expected the second record gone after its delete, got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
