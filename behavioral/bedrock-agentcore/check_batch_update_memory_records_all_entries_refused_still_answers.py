"""batch-update-memory-records-all-entries-refused-still-answers."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-all-entries-refused-still-answers"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_NAMESPACE = "/partial-batch/agent/"
# MemoryRecordId: ^mem-[a-zA-Z0-9-_]*$, length 40 to 50.
_RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")
# MemoryId: ^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_ABSENT_ID = f"mem-{uuid.UUID(int=1)}"
_OTHER_ABSENT_ID = f"mem-{uuid.UUID(int=2)}"


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _drop_memory(control, memory_id):
    """Delete the memory once it has left CREATING; an absent memory is already gone."""
    deadline = time.monotonic() + 45
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETING":
            return
        if status != "CREATING":
            control.delete_memory(memoryId=memory_id)
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"memory {memory_id} still CREATING, so it was not deleted")
        time.sleep(2)


def _active_memory(ctx, control):
    name = ctx.unique_name("sim2real_pb").replace("-", "_")[:48]
    made = control.create_memory(name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})
    memory_id = made["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), f"memory id {memory_id!r} is outside the MemoryId pattern"
    assert made["memory"]["arn"].endswith(f":{ctx.account}:memory/{memory_id}"), (
        f"memory arn {made['memory']['arn']!r} should end with this account's memory/{memory_id}"
    )
    deadline = time.monotonic() + _budget_s(ctx, 600, 120)
    status = made["memory"]["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert status == "ACTIVE", f"memory {name!r} reached status {status!r}, expected 'ACTIVE'"
    return memory_id


def _seed_records(data, memory_id, texts):
    """Create one record per text; the data plane may briefly refuse a just-ACTIVE memory."""
    records = [
        {"requestIdentifier": f"seed{i}", "namespaces": [_NAMESPACE],
         "content": {"text": text}, "timestamp": _now()}
        for i, text in enumerate(texts)
    ]
    for attempt in range(10):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=records)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert out["failedRecords"] == [], f"seeding refused entries: {out['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in out["successfulRecords"]}
    assert sorted(ids) == [f"seed{i}" for i in range(len(texts))], f"seeded {ids!r}"
    seeded = [ids[f"seed{i}"] for i in range(len(texts))]
    malformed = [rid for rid in seeded if not _RECORD_ID.fullmatch(rid)]
    assert not malformed, f"memoryRecordId values outside the MemoryRecordId pattern: {malformed!r}"
    assert len(set(seeded)) == len(seeded), f"seeded records share a memoryRecordId: {seeded!r}"
    return seeded


def _text_of(data, memory_id, record_id):
    rec = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    return rec["content"]["text"]


def _await_text(ctx, data, memory_id, record_id, want):
    deadline = time.monotonic() + _budget_s(ctx, 90, 60)
    last = None
    while True:
        try:
            last = _text_of(data, memory_id, record_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = "<not found>"
        if last == want:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"record text stayed {last!r}, expected {want!r}")
        time.sleep(2)


def _listed_texts(data, memory_id):
    texts = {}
    token = None
    while True:
        kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = data.list_memory_records(**kwargs)
        for summary in page["memoryRecordSummaries"]:
            texts[summary["memoryRecordId"]] = summary["content"]["text"]
        token = page.get("nextToken")
        if not token:
            return texts


def _settled_listing(ctx, data, memory_id, want):
    """The namespace listing once it equals ``want``; raise with the last read if it never does."""
    deadline = time.monotonic() + _budget_s(ctx, 60, 60)
    while True:
        listed = _listed_texts(data, memory_id)
        if listed == want:
            return listed
        if time.monotonic() >= deadline:
            raise AssertionError(f"namespace listing stayed {listed!r}, expected {want!r}")
        time.sleep(2)


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchUpdateMemoryRecords call whose every entry names an absent record still answers 200,
    with an empty successfulRecords and every entry in failedRecords; nothing in the memory changes.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)

    (kept,) = _seed_records(data, memory_id, ["Speaks French."])
    _await_text(ctx, data, memory_id, kept, "Speaks French.")
    # A record reads back before the namespace index lists it; batch writes go after both.
    _settled_listing(ctx, data, memory_id, {kept: "Speaks French."})

    answer = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": rid, "timestamp": _now(), "namespaces": [_NAMESPACE],
             "content": {"text": "Speaks Spanish."}}
            for rid in (_ABSENT_ID, _OTHER_ABSENT_ID)
        ],
    )
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a fully refused batch should still answer 200, got {status!r}"
    assert answer["successfulRecords"] == [], (
        f"no entry named a real record, yet successfulRecords is {answer['successfulRecords']!r}"
    )
    refused = {
        r["memoryRecordId"]: (r["status"], r.get("errorCode"), r.get("errorMessage"))
        for r in answer["failedRecords"]
    }
    gone = ("FAILED", 404, "Memory record not found")
    assert len(answer["failedRecords"]) == 2 and refused == {
        _ABSENT_ID: gone, _OTHER_ABSENT_ID: gone
    }, f"failedRecords should list both absent ids once each as a 404, got {answer['failedRecords']!r}"

    listed = _settled_listing(ctx, data, memory_id, {kept: "Speaks French."})
    assert listed == {kept: "Speaks French."}, (
        f"a fully refused batch must leave the namespace as it was, got {listed!r}"
    )
    got = _error(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=_OTHER_ABSENT_ID))
    assert got == ("ResourceNotFoundException", "The memory record was not found"), (
        f"a refused entry must not create its record; GetMemoryRecord answered {got!r}"
    )

    control_answer = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[{"memoryRecordId": kept, "timestamp": _now(), "namespaces": [_NAMESPACE],
                  "content": {"text": "Speaks Spanish."}}],
    )
    pair = (control_answer["successfulRecords"], control_answer["failedRecords"])
    assert pair == ([{"memoryRecordId": kept, "status": "SUCCEEDED"}], []), (
        f"the same update naming the real record should succeed, got {pair!r}"
    )
    _await_text(ctx, data, memory_id, kept, "Speaks Spanish.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
