"""batch-delete-memory-records-partial-refusal-spares-the-accepted-entry."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-partial-refusal-spares-the-accepted-entry"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_NAMESPACE = "/orders/partial/"
_GHOST_ID = "mem-" + "0f1e2d3c4b5a69788796a5b4c3d2e1f0aa11bb22"
_SETTLING = ("CREATING", "UPDATING", "DELETING")
_RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchDeleteMemoryRecords naming one live and one unknown record deletes the live one, lists
    the unknown one alone under failedRecords with its reason, and leaves the untouched record.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _new_memory(ctx, control)
    created = _create_records(data, memory_id, ["doomed", "bystander"])
    doomed, bystander = created["doomed"], created["bystander"]

    _wait_listed(ctx, data, memory_id, lambda ids: {doomed, bystander} <= ids)

    answer = data.batch_delete_memory_records(
        memoryId=memory_id,
        records=[
            {"memoryRecordId": doomed, "namespace": _NAMESPACE},
            {"memoryRecordId": _GHOST_ID, "namespace": _NAMESPACE},
        ],
    )
    ok = answer["successfulRecords"]
    bad = answer["failedRecords"]
    assert [r["memoryRecordId"] for r in ok] == [doomed], (
        f"successfulRecords should hold only the live record, got {_summary(ok, doomed)!r}; "
        f"failedRecords {_summary(bad, doomed)!r}"
    )
    assert [r["memoryRecordId"] for r in bad] == [_GHOST_ID], (
        f"failedRecords should hold only the unknown record id, got {_ids(bad)!r}"
    )
    assert ok[0]["status"] == "SUCCEEDED", f"accepted entry status {ok[0]['status']!r}"
    refused = bad[0]
    assert refused["status"] == "FAILED", f"refused entry status {refused['status']!r}"
    got = (refused.get("errorCode"), refused.get("errorMessage"))
    assert got == (404, "Memory record not found"), (
        f"refused entry should carry (404, 'Memory record not found'), got {got!r}"
    )

    code, message = _refusal(lambda: data.get_memory_record(memoryId=memory_id,
                                                            memoryRecordId=doomed))
    assert (code, message) == ("ResourceNotFoundException", "The memory record was not found"), (
        f"GetMemoryRecord on the deleted record answered {(code, message)!r}"
    )
    kept = data.get_memory_record(memoryId=memory_id, memoryRecordId=bystander)["memoryRecord"]
    assert kept["content"]["text"] == _text("bystander"), (
        f"the untouched record's content changed: {kept['content']!r}"
    )
    listed = _wait_listed(ctx, data, memory_id, lambda ids: doomed not in ids)
    assert bystander in listed, (
        f"the untouched record left ListMemoryRecords; {len(listed)} record(s) remain"
    )


def _text(label: str) -> str:
    return f"Order note {label}: the parcel ships on Tuesday."


def _ids(records) -> list:
    return [r.get("memoryRecordId") for r in records]


def _summary(records, live: str) -> list:
    """Each entry as (live|unknown|other, status, errorCode, errorMessage), naming no minted id."""
    def who(rid):
        return "live" if rid == live else "unknown" if rid == _GHOST_ID else "other"

    return [(who(r.get("memoryRecordId")), r.get("status"), r.get("errorCode"),
             r.get("errorMessage")) for r in records]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_records(data, memory_id: str, labels: list) -> dict:
    """Write one record per label and return {label: memoryRecordId}."""
    now = _dt.datetime.now(_dt.timezone.utc)
    answer = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[
            {
                "requestIdentifier": f"req-{label}",
                "namespaces": [_NAMESPACE],
                "content": {"text": _text(label)},
                "timestamp": now,
            }
            for label in labels
        ],
    )
    assert answer["failedRecords"] == [], f"setup records refused: {answer['failedRecords']!r}"
    by_request = {r["requestIdentifier"]: r["memoryRecordId"] for r in answer["successfulRecords"]}
    assert set(by_request) == {f"req-{label}" for label in labels}, (
        f"setup answered request identifiers {sorted(by_request)!r}"
    )
    malformed = [len(rid) for rid in by_request.values() if not _RECORD_ID.fullmatch(rid)]
    assert not malformed, (
        f"minted memoryRecordId values should be 'mem-' and 36 to 46 id characters; "
        f"{len(malformed)} of length {malformed!r} are not"
    )
    return {label: by_request[f"req-{label}"] for label in labels}


def _listed_ids(data, memory_id: str) -> set:
    ids: set = set()
    kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE}
    while True:
        page = data.list_memory_records(**kwargs)
        ids.update(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _wait_listed(ctx, data, memory_id: str, done) -> set:
    """Poll ListMemoryRecords until ``done(ids)``; records are indexed after the write returns."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        ids = _listed_ids(data, memory_id)
        if done(ids):
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"ListMemoryRecords never converged; it lists {len(ids)} record(s)")
        time.sleep(2.0)


def _memory_status(control, memory_id: str):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is settled, then wait until it is gone."""
    deadline = time.monotonic() + 600.0
    asked = False
    while True:
        status = _memory_status(control, memory_id)
        if status is None:
            return
        if not asked and status not in _SETTLING:
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present in status {status!r} after 600 s")
        time.sleep(2.0)


def _new_memory(ctx, control) -> str:
    name = "memtest_" + ctx.unique_name("bdel").replace("-", "_")[-38:]
    made = control.create_memory(name=name, eventExpiryDuration=3, tags={"purpose": CHECK})
    memory_id = made["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"the memory id should be its name, '-' and 10 alphanumerics; got {len(memory_id)} chars"
    )
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    status = made["memory"]["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2.0)
        status = _memory_status(control, memory_id)
    assert status == "ACTIVE", f"memory reached status {status!r}, expected ACTIVE"
    return memory_id


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
