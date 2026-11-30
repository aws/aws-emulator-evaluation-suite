"""batch-update-memory-records-all-unknown-ids-refused-record-unchanged."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-all-unknown-ids-refused-record-unchanged"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_ACTIVE_WAIT_S = 300
_GONE_WAIT_S = 600
_NAMESPACE = "/fleet/vehicles"
# A minted memory record id is "mem-" followed by a lowercase UUID.
_RECORD_ID_RE = re.compile(r"mem-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _remove_memory(control, memory_id: str, wait_s: float = _GONE_WAIT_S) -> None:
    """Delete the memory and block until it is no longer found."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + wait_s
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory survived {wait_s}s after DeleteMemory")
        time.sleep(2)


def _memory(ctx, control) -> str:
    name = "sim2real_" + uuid.uuid4().hex[:24]
    created = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = created["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[A-Za-z0-9]{10}", memory_id), (
        f"memory id is not the name plus a 10-character suffix: {len(memory_id)} chars"
    )
    deadline = time.monotonic() + _ACTIVE_WAIT_S
    state = created["status"]
    while state != "ACTIVE":
        assert state == "CREATING", f"memory went to {state!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "memory never reached ACTIVE"
        time.sleep(2)
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
    return memory_id


def _seed(data, memory_id: str, texts: dict[str, str]) -> dict[str, str]:
    """Store one record per requestIdentifier and return their minted ids; retries while a fresh
    memory's data plane refuses writes."""
    now = dt.datetime.now(dt.timezone.utc)
    records = [
        {"requestIdentifier": key, "namespaces": [_NAMESPACE], "content": {"text": text}, "timestamp": now}
        for key, text in texts.items()
    ]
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
    assert resp["failedRecords"] == [], f"seed records refused: {resp['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in resp["successfulRecords"]}
    assert sorted(ids) == sorted(texts), f"expected one id per seed record, got {sorted(ids)!r}"
    misshapen = sorted(k for k, v in ids.items() if not _RECORD_ID_RE.fullmatch(v))
    assert misshapen == [], f"minted record ids not shaped mem-<uuid> for {misshapen!r}"
    return ids


def _text(data, memory_id: str, record_id: str) -> str:
    return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]["content"]["text"]


def _listed(data, memory_id: str) -> dict[str, str]:
    """Every record id in the namespace mapped to its text."""
    found: dict[str, str] = {}
    kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE}
    while True:
        page = data.list_memory_records(**kwargs)
        found.update({s["memoryRecordId"]: s["content"]["text"] for s in page["memoryRecordSummaries"]})
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchUpdateMemoryRecords call naming only unknown ids answers 200 with each id refused
    404 in failedRecords and none succeeded, and the memory's real record keeps its content.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _memory(ctx, control)
    seeded = _seed(data, memory_id, {"van-7": "van 7 at depot north", "van-9": "van 9 at depot east"})
    record_id, control_id = seeded["van-7"], seeded["van-9"]
    assert _text(data, memory_id, record_id) == "van 7 at depot north", "seed record did not read back"

    # Well-formed ids that nothing minted: unknown, not malformed.
    unknown = [f"mem-{uuid.uuid4()}", f"mem-{uuid.uuid4()}"]
    stamp = dt.datetime.now(dt.timezone.utc)
    resp = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": rid, "timestamp": stamp, "content": {"text": "van 7 at depot south"}}
            for rid in unknown
        ],
    )
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"expected the all-refused batch to answer 200, got {status}"
    assert resp["successfulRecords"] == [], (
        f"expected no successful entries, got {len(resp['successfulRecords'])}"
    )
    outcomes = sorted(
        (r["memoryRecordId"], r["status"], r.get("errorCode"), r.get("errorMessage"))
        for r in resp["failedRecords"]
    )
    expected = sorted((rid, "FAILED", 404, "Memory record not found") for rid in unknown)
    assert outcomes == expected, (
        f"expected each unknown id refused FAILED/404 'Memory record not found', got "
        f"{[o[1:] for o in outcomes]!r} for {len(outcomes)} entries"
    )

    # Control: the same update aimed at the second seeded record's real id is accepted and lands.
    applied = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[{"memoryRecordId": control_id, "timestamp": dt.datetime.now(dt.timezone.utc),
                  "content": {"text": "van 7 at depot south"}}],
    )
    assert applied["failedRecords"] == [], f"update of the real id refused: {applied['failedRecords']!r}"
    assert [(r["memoryRecordId"] == control_id, r["status"]) for r in applied["successfulRecords"]] == [
        (True, "SUCCEEDED")
    ], f"expected the real id to succeed, got {len(applied['successfulRecords'])} entries"
    deadline = time.monotonic() + 60
    text = _text(data, memory_id, control_id)
    while text != "van 7 at depot south":
        assert time.monotonic() < deadline, f"accepted update never read back; content {text!r}"
        time.sleep(2)
        text = _text(data, memory_id, control_id)

    # Only after the accepted update has landed: the refused one changed nothing and created nothing.
    assert _text(data, memory_id, record_id) == "van 7 at depot north", (
        f"a refused batch changed the stored record: {_text(data, memory_id, record_id)!r}"
    )
    want = {record_id: "van 7 at depot north", control_id: "van 7 at depot south"}
    deadline = time.monotonic() + 90
    seen = _listed(data, memory_id)
    while seen.get(control_id) != want[control_id]:
        assert time.monotonic() < deadline, f"updated control never listed; saw {len(seen)} records"
        time.sleep(2)
        seen = _listed(data, memory_id)
    assert seen == want, (
        f"expected exactly the two seeded records, got texts {sorted(seen.values())!r} "
        f"across {len(seen)} records"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
