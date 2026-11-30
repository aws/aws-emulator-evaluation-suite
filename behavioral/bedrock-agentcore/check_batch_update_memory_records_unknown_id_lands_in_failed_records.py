"""batch-update-memory-records-unknown-id-lands-in-failed-records."""
from __future__ import annotations

import datetime as _dt
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-unknown-id-lands-in-failed-records"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_SPACE = "/travel/prefs/"
_BEFORE = "Traveller books aisle seats on short flights."
_AFTER = "Traveller now books window seats on every flight."


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(ctx, read, done, *, what: str, limit_s: float):
    """Re-read until ``done(value)``; raise with the last value once the budget is spent."""
    stop = time.monotonic() + _budget_s(ctx, limit_s)
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} did not happen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _retire_memory(control, memory_id: str) -> None:
    """Delete the memory once it is settled and wait until GetMemory no longer finds it."""
    stop = time.monotonic() + 600.0
    pause = 2.0
    issued = False
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not issued and state not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            issued = True
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"memory {memory_id} remained after 600s of teardown")


def _text_of(data, memory_id: str, record_id: str):
    """The stored content text, or the refusal code GetMemoryRecord answers with."""
    try:
        rec = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    except ClientError as exc:
        return ("error", exc.response["Error"]["Code"])
    return rec["content"]["text"]


def _write_one(ctx, data, memory_id: str) -> str:
    """Store one record, retrying while a newly ACTIVE memory still refuses writes."""
    rows = [{
        "requestIdentifier": "seat-pref",
        "namespaces": [_SPACE],
        "content": {"text": _BEFORE},
        "timestamp": _dt.datetime.now(_dt.timezone.utc),
    }]
    stop = time.monotonic() + _budget_s(ctx, 120.0)
    for _ in range(10):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=rows)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or time.monotonic() > stop:
                raise
            time.sleep(2.0)
            continue
        assert out["failedRecords"] == [], f"the record was not written: {out['failedRecords']!r}"
        assert len(out["successfulRecords"]) == 1, f"write returned {out['successfulRecords']!r}"
        return out["successfulRecords"][0]["memoryRecordId"]
    raise AssertionError("the memory never accepted the record")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchUpdateMemoryRecords rewrites the existing record and reports the never-created id in
    failedRecords with its error code and message; the update of the real record is not rolled back.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real-bupd-").replace("-", "_")[:48]
    made = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK},
        description="sim2real batch update partial failure",
    )["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda mid=memory_id: _retire_memory(control, mid))

    state = _until(
        ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s != "CREATING", what="memory leaving CREATING", limit_s=600.0,
    )
    assert state == "ACTIVE", f"memory settled in {state!r}, expected ACTIVE"

    real_id = _write_one(ctx, data, memory_id)
    _until(ctx, lambda: _text_of(data, memory_id, real_id), lambda t: t == _BEFORE,
           what="the record becoming readable", limit_s=90.0)

    ghost_id = f"mem-{uuid.uuid4()}"
    now = _dt.datetime.now(_dt.timezone.utc)
    out = data.batch_update_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": real_id, "timestamp": now, "content": {"text": _AFTER},
             "namespaces": [_SPACE]},
            {"memoryRecordId": ghost_id, "timestamp": now, "content": {"text": _AFTER},
             "namespaces": [_SPACE]},
        ],
    )

    ok = [(r["memoryRecordId"], r["status"]) for r in out["successfulRecords"]]
    assert ok == [(real_id, "SUCCEEDED")], (
        f"successfulRecords was {out['successfulRecords']!r}; failedRecords {out['failedRecords']!r}"
    )
    bad = [
        (r["memoryRecordId"], r["status"], r.get("errorCode"), r.get("errorMessage"))
        for r in out["failedRecords"]
    ]
    assert bad == [(ghost_id, "FAILED", 404, "Memory record not found")], (
        f"failedRecords was {bad!r}"
    )

    text = _until(ctx, lambda: _text_of(data, memory_id, real_id), lambda t: t != _BEFORE,
                  what="the update becoming visible", limit_s=90.0)
    assert text == _AFTER, f"the updated record now reads {text!r}, expected the new content"

    ghost = _refused(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=ghost_id))
    assert ghost == ("ResourceNotFoundException", "The memory record was not found"), (
        f"the failed update left a readable record for the unknown id: {ghost!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
