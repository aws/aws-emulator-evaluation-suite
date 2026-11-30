"""batch-update-memory-records-failed-entries-keep-their-own-record-ids."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-failed-entries-keep-their-own-record-ids"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_NAMESPACE = "/partial-batch/agent/"
# MemoryRecordId: ^mem-[a-zA-Z0-9-_]*$, length 40 to 50.
_RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")
# MemoryId: ^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_ABSENT_ID = f"mem-{uuid.UUID(int=1)}"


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
    """BatchUpdateMemoryRecords reports each refused entry under the record id that entry named,
    so a deleted id and a never-created id stay apart while the live entry beside them applies.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)

    live, doomed = _seed_records(data, memory_id, ["Works night shifts.", "Owns a bicycle."])
    _await_text(ctx, data, memory_id, live, "Works night shifts.")
    _await_text(ctx, data, memory_id, doomed, "Owns a bicycle.")
    # A record reads back before the namespace index lists it; batch writes go after both.
    _settled_listing(ctx, data, memory_id, {live: "Works night shifts.", doomed: "Owns a bicycle."})
    data.delete_memory_record(memoryId=memory_id, memoryRecordId=doomed)
    _await_gone(ctx, data, memory_id, doomed)

    answer = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": doomed, "timestamp": _now(), "namespaces": [_NAMESPACE],
             "content": {"text": "Owns two bicycles."}},
            {"memoryRecordId": live, "timestamp": _now(), "namespaces": [_NAMESPACE],
             "content": {"text": "Works day shifts."}},
            {"memoryRecordId": _ABSENT_ID, "timestamp": _now(), "namespaces": [_NAMESPACE],
             "content": {"text": "Never stored."}},
        ],
    )
    accepted = [(r["memoryRecordId"], r["status"]) for r in answer["successfulRecords"]]
    assert accepted == [(live, "SUCCEEDED")], (
        f"successfulRecords should hold only the live record, got {accepted!r}; "
        f"failedRecords was {answer['failedRecords']!r}"
    )
    refused = {}
    for entry in answer["failedRecords"]:
        assert entry["memoryRecordId"] not in refused, (
            f"failedRecords names {entry['memoryRecordId']!r} twice: {answer['failedRecords']!r}"
        )
        refused[entry["memoryRecordId"]] = (
            entry["status"], entry.get("errorCode"), entry.get("errorMessage")
        )
    gone = ("FAILED", 404, "Memory record not found")
    assert refused == {doomed: gone, _ABSENT_ID: gone}, (
        f"failedRecords should name the deleted id and the never-created id, each as a 404, "
        f"got {refused!r}"
    )

    _await_text(ctx, data, memory_id, live, "Works day shifts.")
    got = _error(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=doomed))
    assert got == ("ResourceNotFoundException", "The memory record was not found"), (
        f"the refused update must not bring the deleted record back; GetMemoryRecord said {got!r}"
    )
    listed = _settled_listing(ctx, data, memory_id, {live: "Works day shifts."})
    assert listed == {live: "Works day shifts."}, (
        f"the namespace should hold only the live record, got {listed!r}"
    )


def _await_gone(ctx, data, memory_id, record_id):
    deadline = time.monotonic() + _budget_s(ctx, 60, 60)
    while True:
        try:
            data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"deleted record {record_id} is still readable")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
