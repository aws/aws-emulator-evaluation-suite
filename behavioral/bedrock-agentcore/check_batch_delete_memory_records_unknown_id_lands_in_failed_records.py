"""batch-delete-memory-records-unknown-id-lands-in-failed-records."""
from __future__ import annotations

import datetime as _dt
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-unknown-id-lands-in-failed-records"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_NAMESPACE = "/orders/feedback/"


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _wait_for(ctx, read, done, *, what: str, limit_s: float):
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


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of CREATING, then wait until GetMemory reports it gone."""
    stop = time.monotonic() + 600.0
    pause = 2.0
    asked = False
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and state not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"memory {memory_id} was still present 600s into its teardown")


def _record_state(data, memory_id: str, record_id: str) -> str:
    """'present' while GetMemoryRecord answers, else the refusal code it returns."""
    try:
        data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


def _create_record(ctx, data, memory_id: str) -> str:
    """Write one record, retrying while a just-ACTIVE memory still refuses data-plane writes."""
    body = [{
        "requestIdentifier": "keep-out",
        "namespaces": [_NAMESPACE],
        "content": {"text": "Customer asked that parcels be left at the side door."},
        "timestamp": _dt.datetime.now(_dt.timezone.utc),
    }]
    stop = time.monotonic() + _budget_s(ctx, 120.0)
    for _ in range(10):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or time.monotonic() > stop:
                raise
            time.sleep(2.0)
            continue
        assert out["failedRecords"] == [], f"the seed record was not written: {out['failedRecords']!r}"
        assert len(out["successfulRecords"]) == 1, f"seed write returned {out['successfulRecords']!r}"
        return out["successfulRecords"][0]["memoryRecordId"]
    raise AssertionError("the memory never accepted the seed record")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDeleteMemoryRecords deletes the existing record and reports the never-created id in
    failedRecords with its error code and message, rather than failing or dropping the batch.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real-bdel-").replace("-", "_")[:48]
    made = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK},
        description="sim2real batch delete partial failure",
    )["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    assert made["status"] in ("CREATING", "ACTIVE"), f"CreateMemory answered status {made['status']!r}"

    state = _wait_for(
        ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s != "CREATING", what="memory leaving CREATING", limit_s=600.0,
    )
    assert state == "ACTIVE", f"memory settled in {state!r}, expected ACTIVE"

    real_id = _create_record(ctx, data, memory_id)
    _wait_for(ctx, lambda: _record_state(data, memory_id, real_id), lambda s: s == "present",
              what="the seed record becoming readable", limit_s=90.0)

    ghost_id = f"mem-{uuid.uuid4()}"
    out = data.batch_delete_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": real_id, "namespace": _NAMESPACE},
            {"memoryRecordId": ghost_id, "namespace": _NAMESPACE},
        ],
    )

    ok = [(r["memoryRecordId"], r["status"]) for r in out["successfulRecords"]]
    assert ok == [(real_id, "SUCCEEDED")], (
        f"successfulRecords was {out['successfulRecords']!r}; failedRecords {out['failedRecords']!r}"
    )

    assert len(out["failedRecords"]) == 1, f"failedRecords was {out['failedRecords']!r}"
    failed = out["failedRecords"][0]
    assert failed["memoryRecordId"] == ghost_id, (
        f"failedRecords names {failed['memoryRecordId']!r}, not the never-created id"
    )
    assert failed["status"] == "FAILED", f"failed entry has status {failed['status']!r}"
    got = (failed.get("errorCode"), failed.get("errorMessage"))
    assert got == (404, "Memory record not found"), (
        f"failed entry reported (errorCode, errorMessage) {got!r}"
    )

    gone = _wait_for(ctx, lambda: _record_state(data, memory_id, real_id),
                     lambda s: s != "present", what="the deleted record disappearing", limit_s=90.0)
    assert gone == "ResourceNotFoundException", f"reading the deleted record answered {gone!r}"

    code_msg = _refusal(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=ghost_id))
    assert code_msg == ("ResourceNotFoundException", "The memory record was not found"), (
        f"reading the never-created id answered {code_msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
