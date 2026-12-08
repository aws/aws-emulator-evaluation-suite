"""batch-update-memory-records-rewrites-each-named-record."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-rewrites-each-named-record"
GROUP = "memory-records"
SERVICES = ["bedrock-agentcore"]

_SCOPE = "/garden/plots/"
# MemoryRecordId is ^mem-[a-zA-Z0-9-_]*$ with 40 to 50 characters in all.
_RECORD_ID = re.compile(r"mem-[A-Za-z0-9_-]{36,46}")


def _wait_s(ctx, cap: float, keep: float) -> float:
    """Seconds to spend waiting: ``cap``, cut to leave ``keep`` of the run's time, never under 20."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(20.0, min(cap, left - keep))


def _until(ctx, read, done, what: str, cap: float, keep: float = 60.0):
    """Re-read until ``done(value)``; raise naming the last value when the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap, keep)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(2)


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory once it is past CREATING; it holds no key or role, so DELETING is enough."""
    deadline = time.monotonic() + 40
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
            raise AssertionError("memory still CREATING at the end of its teardown, so it was not deleted")
        time.sleep(2)


def _memory(ctx, control) -> str:
    name = ctx.unique_name("sim2real_garden").replace("-", "_")[:48]
    out = control.create_memory(name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})["memory"]
    memory_id = out["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert out["arn"] == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:memory/{memory_id}", (
        f"memory arn {out['arn']!r} does not name this region, account and memory id"
    )
    status = _until(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                    lambda s: s != "CREATING", "memory never left CREATING", 600, 180)
    assert status == "ACTIVE", f"memory settled as {status!r}, expected 'ACTIVE'"
    return memory_id


def _create_records(data, memory_id: str, notes: dict) -> dict:
    """Store one record per note; a memory that just turned ACTIVE may refuse writes briefly."""
    entries = [{"requestIdentifier": key, "namespaces": [_SCOPE], "content": {"text": text},
                "timestamp": dt.datetime.now(dt.timezone.utc)} for key, text in notes.items()]
    for attempt in range(8):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=entries)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)
    assert out["failedRecords"] == [], f"record creation refused {out['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in out["successfulRecords"]}
    assert set(ids) == set(notes), f"created requestIdentifiers {sorted(ids)!r}, expected {sorted(notes)!r}"
    bad = [i for i in ids.values() if not _RECORD_ID.fullmatch(i)]
    assert not bad, f"memoryRecordId values outside the MemoryRecordId pattern: {bad!r}"
    return ids


def _text(data, memory_id: str, record_id: str):
    try:
        return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]["content"]["text"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _scope_listing(data, memory_id: str) -> dict:
    listed, token = {}, None
    while True:
        args = {"memoryId": memory_id, "namespace": _SCOPE, "maxResults": 20}
        if token:
            args["nextToken"] = token
        page = data.list_memory_records(**args)
        listed.update({s["memoryRecordId"]: s["content"]["text"] for s in page["memoryRecordSummaries"]})
        token = page.get("nextToken")
        if not token:
            return listed


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchUpdateMemoryRecords reports every named record SUCCEEDED with none failed, each record
    then reads and lists with its new text under the same id, and a record left out keeps its text.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _memory(ctx, control)

    before = {"tomato": "Plot 1 grows tomatoes.", "bean": "Plot 2 grows beans.", "kale": "Plot 3 grows kale."}
    ids = _create_records(data, memory_id, before)
    by_id = {ids[k]: text for k, text in before.items()}
    _until(ctx, lambda: _scope_listing(data, memory_id), lambda got: got == by_id,
           "the namespace never listed the three created records", 120)

    after = {"tomato": "Plot 1 now grows peppers.", "bean": "Plot 2 now grows peas."}
    answer = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[{"memoryRecordId": ids[k], "content": {"text": text}, "namespaces": [_SCOPE],
                  "timestamp": dt.datetime.now(dt.timezone.utc)} for k, text in after.items()],
    )
    assert answer["failedRecords"] == [], f"failedRecords should be empty, got {answer['failedRecords']!r}"
    reported = sorted((r["memoryRecordId"], r["status"]) for r in answer["successfulRecords"])
    expected = sorted((ids[k], "SUCCEEDED") for k in after)
    assert reported == expected, f"successfulRecords (id, status) {reported!r}, expected {expected!r}"

    want = {ids["tomato"]: after["tomato"], ids["bean"]: after["bean"], ids["kale"]: before["kale"]}
    listed = _until(ctx, lambda: _scope_listing(data, memory_id), lambda got: got == want,
                    "the namespace listing never showed the updated texts", 120)
    assert listed == want, f"namespace listing {listed!r}, expected {want!r}"
    for key in ("tomato", "bean", "kale"):
        got = _until(ctx, lambda k=key: _text(data, memory_id, ids[k]), lambda t, k=key: t == want[ids[k]],
                     f"GetMemoryRecord for {key} never returned {want[ids[key]]!r}", 60)
        assert got == want[ids[key]], f"record {key} reads {got!r}, expected {want[ids[key]]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
