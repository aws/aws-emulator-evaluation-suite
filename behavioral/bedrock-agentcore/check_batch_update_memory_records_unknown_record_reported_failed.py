"""batch-update-memory-records-unknown-record-reported-failed."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-unknown-record-reported-failed"
GROUP = "memory-records"
SERVICES = ["bedrock-agentcore"]

_SETTLING = ("CREATING", "UPDATING", "DELETING")


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _retire_memory(control, memory_id, budget_s=600.0):
    """Delete the memory once it leaves a settling status, then wait until reads say not found."""
    stop = time.monotonic() + budget_s
    note = None
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state not in _SETTLING:
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                if err.response["Error"]["Code"] not in ("ConflictException", "ValidationException"):
                    raise
                note = err.response["Error"]["Code"]
        time.sleep(2.0)
    raise AssertionError(f"memory still readable after {budget_s}s of teardown (last refusal {note!r})")


def _active_memory(ctx, control):
    name = "sim2real" + ctx.unique_name("bum").replace("-", "_")[:40]
    made = control.create_memory(name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda m=memory_id: _retire_memory(control, m))
    state = made["status"]
    stop = time.monotonic() + _budget_s(ctx, 600.0, 120.0)
    while state == "CREATING" and time.monotonic() < stop:
        time.sleep(2.0)
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert state == "ACTIVE", f"memory settled in status {state!r}, expected 'ACTIVE'"
    return memory_id


def _seed_record(data, memory_id, namespace):
    """BatchCreateMemoryRecords one record, retried while a just-ACTIVE memory refuses writes."""
    for attempt in range(8):
        try:
            made = data.batch_create_memory_records(memoryId=memory_id, records=[{
                "requestIdentifier": "seed",
                "namespaces": [namespace],
                "content": {"text": "The preferred seat is by the aisle."},
                "timestamp": dt.datetime.now(dt.timezone.utc),
            }])
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    assert made["failedRecords"] == [], f"seeding the record failed: {made['failedRecords']!r}"
    assert len(made["successfulRecords"]) == 1, f"seeding answered {made['successfulRecords']!r}"
    return made["successfulRecords"][0]["memoryRecordId"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchUpdateMemoryRecords reports a well-formed record id the memory does not hold under
    failedRecords with its error code and message, while the batch's existing record is updated.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)
    namespace = "sim2real/prefs"

    real_id = _seed_record(data, memory_id, namespace)
    ghost_id = "mem-" + "z" * 36
    assert ghost_id != real_id, "the made-up record id collided with the seeded one"

    stamp = dt.datetime.now(dt.timezone.utc)
    answer = data.batch_update_memory_records(memoryId=memory_id, records=[
        {"memoryRecordId": real_id, "timestamp": stamp,
         "content": {"text": "The preferred seat is by the window."}},
        {"memoryRecordId": ghost_id, "timestamp": stamp,
         "content": {"text": "This record was never created."}},
    ])
    failed = answer["failedRecords"]
    assert failed == [{"memoryRecordId": ghost_id, "status": "FAILED", "errorCode": 404,
                       "errorMessage": "Memory record not found"}], (
        f"the unknown record id was reported as {failed!r}"
    )
    done = answer["successfulRecords"]
    assert [(r["memoryRecordId"], r["status"]) for r in done] == [(real_id, "SUCCEEDED")], (
        f"the existing record was reported as {done!r}"
    )

    wanted = "The preferred seat is by the window."
    text = None
    for _ in range(15):
        text = data.get_memory_record(memoryId=memory_id, memoryRecordId=real_id)["memoryRecord"][
            "content"]["text"]
        if text == wanted:
            break
        time.sleep(2.0)
    assert text == wanted, f"the existing record reads {text!r} after the batch, expected {wanted!r}"

    got = _refusal(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=ghost_id))
    assert got == ("ResourceNotFoundException", "The memory record was not found"), (
        f"reading the unknown record id after the batch answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
