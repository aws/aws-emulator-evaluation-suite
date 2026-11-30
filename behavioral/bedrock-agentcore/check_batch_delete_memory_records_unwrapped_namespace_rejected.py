"""batch-delete-memory-records-unwrapped-namespace-rejected."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-unwrapped-namespace-rejected"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_WRAPPED = "/support/notes/"
_BARE = "support/notes"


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


def _settle(ctx, read, done, *, what: str, limit_s: float):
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


def _remove_memory(control, memory_id: str) -> None:
    """Issue DeleteMemory once the memory is settled, then wait for GetMemory to stop finding it."""
    stop = time.monotonic() + 600.0
    pause = 2.0
    sent = False
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and state not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"memory {memory_id} outlived its 600s teardown")


def _read_record(data, memory_id: str, record_id: str):
    """The record GetMemoryRecord returns, or the refusal code when it has none."""
    try:
        return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _seed(ctx, data, memory_id: str) -> str:
    """One record under the wrapped namespace, retried while a fresh memory refuses writes."""
    rows = [{
        "requestIdentifier": "seed-note",
        "namespaces": [_WRAPPED],
        "content": {"text": "The account prefers callbacks after 4pm."},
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
        assert out["failedRecords"] == [], f"seeding failed: {out['failedRecords']!r}"
        assert len(out["successfulRecords"]) == 1, f"seeding returned {out['successfulRecords']!r}"
        return out["successfulRecords"][0]["memoryRecordId"]
    raise AssertionError("the memory never accepted the seed record")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch delete naming the namespace without its leading and trailing '/' fails that record
    with a 400 entry and leaves it stored; the identical delete with the wrapped namespace removes it.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real-nsdel-").replace("-", "_")[:48]
    made = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK},
        description="sim2real namespace form on batch delete",
    )["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))

    state = _settle(
        ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s != "CREATING", what="memory leaving CREATING", limit_s=600.0,
    )
    assert state == "ACTIVE", f"memory settled in {state!r}, expected ACTIVE"

    record_id = _seed(ctx, data, memory_id)
    stored = _settle(ctx, lambda: _read_record(data, memory_id, record_id),
                     lambda r: isinstance(r, dict), what="the seed record becoming readable",
                     limit_s=90.0)
    assert stored["namespaces"] == [_WRAPPED], f"seed record stored namespaces {stored['namespaces']!r}"

    bare = data.batch_delete_memory_records(
        memoryId=memory_id, records=[{"memoryRecordId": record_id, "namespace": _BARE}],
    )
    assert bare["successfulRecords"] == [], (
        f"the unwrapped-namespace delete reported successes {bare['successfulRecords']!r}"
    )
    entries = [
        (r["memoryRecordId"], r["status"], r.get("errorCode"), r.get("errorMessage"))
        for r in bare["failedRecords"]
    ]
    want = (record_id, "FAILED", 400,
            f"namespace '{_BARE}' is not normalized. Use one leading and one trailing '/'.")
    assert entries == [want], f"failedRecords for the unwrapped namespace were {entries!r}"

    kept = _read_record(data, memory_id, record_id)
    assert isinstance(kept, dict), f"after the refused delete the record read answered {kept!r}"
    assert kept["content"]["text"] == "The account prefers callbacks after 4pm.", (
        f"the refused delete altered the record content to {kept['content']!r}"
    )

    wrapped = data.batch_delete_memory_records(
        memoryId=memory_id, records=[{"memoryRecordId": record_id, "namespace": _WRAPPED}],
    )
    assert wrapped["failedRecords"] == [], f"wrapped delete failed: {wrapped['failedRecords']!r}"
    done = [(r["memoryRecordId"], r["status"]) for r in wrapped["successfulRecords"]]
    assert done == [(record_id, "SUCCEEDED")], f"wrapped delete reported {done!r}"

    _settle(ctx, lambda: _read_record(data, memory_id, record_id),
            lambda r: not isinstance(r, dict), what="the deleted record disappearing", limit_s=90.0)
    after = _refusal(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id))
    assert after == ("ResourceNotFoundException", "The memory record was not found"), (
        f"reading the deleted record answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
