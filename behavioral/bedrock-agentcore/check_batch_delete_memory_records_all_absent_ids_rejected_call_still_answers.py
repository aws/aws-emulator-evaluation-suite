"""batch-delete-memory-records-all-absent-ids-rejected-call-still-answers."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-all-absent-ids-rejected-call-still-answers"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_UNSETTLED = ("CREATING", "DELETING")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _wait_memory(control, memory_id, *, budget_s):
    """The memory's status once it leaves CREATING; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status not in _UNSETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_memory(control, memory_id):
    """Delete the memory and wait until GetMemory answers not-found."""
    deadline = time.monotonic() + 600
    sent = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in _UNSETTLED:
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory {memory_id} still {status!r} after its delete")
        time.sleep(2)


def _new_memory(ctx, control):
    name = ctx.unique_name("sim2real").replace("-", "_")[:48]
    memory = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    status = _wait_memory(control, memory_id, budget_s=min(300.0, _wait_budget(ctx, 120)))
    assert status == "ACTIVE", f"memory settled at {status!r}, expected 'ACTIVE'"
    return memory_id


def _write(data, memory_id, records, *, budget_s):
    """BatchCreateMemoryRecords, retried only while a just-ACTIVE memory still says it is not active."""
    deadline = time.monotonic() + budget_s
    for _ in range(10):
        try:
            return data.batch_create_memory_records(memoryId=memory_id, records=records)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "not active" not in err["Message"]:
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)
    raise AssertionError("memory never accepted a batch write after 10 attempts")


def _listed(data, memory_id, namespace):
    ids = {}
    token = None
    for _ in range(10):
        page = {"memoryId": memory_id, "namespace": namespace, "maxResults": 100}
        if token:
            page["nextToken"] = token
        resp = data.list_memory_records(**page)
        for s in resp["memoryRecordSummaries"]:
            ids[s["memoryRecordId"]] = s["content"]["text"]
        token = resp.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListMemoryRecords kept paginating past 10 pages")


def _poll(read, want, *, budget_s, what):
    deadline = time.monotonic() + budget_s
    seen = read()
    while not want(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)
        seen = read()
    return seen




def _seed(data, memory_id, namespace, texts):
    """Store one record per text and return {requestIdentifier: memoryRecordId}."""
    now = dt.datetime.now(dt.timezone.utc)
    records = [
        {"requestIdentifier": rid, "namespaces": [namespace], "content": {"text": text},
         "timestamp": now}
        for rid, text in texts.items()
    ]
    resp = _write(data, memory_id, records, budget_s=60)
    assert resp["failedRecords"] == [], f"seeding refused entries: {resp['failedRecords']!r}"
    made = {r["requestIdentifier"]: r["memoryRecordId"] for r in resp["successfulRecords"]}
    assert set(made) == set(texts), f"seeding stored {sorted(made)!r}, expected {sorted(texts)!r}"
    return made


def _absent_id(seed: str) -> str:
    """A well-formed memory record id that no record carries, ending in ``seed``."""
    return "mem-" + seed.rjust(40, "0")[-40:]


def _not_found(fn):
    """(code, message) of the refusal; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the read should be refused, but it returned {result!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A batch delete whose every id names no record still answers, with each id refused in
    failedRecords and none in successfulRecords, and deletes nothing it did not name.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    run_tag = ctx.unique_name("t").replace("-", "")
    namespace = f"/allrefused/{run_tag}/"
    texts = {"keeper": f"keeper {run_tag}"}
    keeper = _seed(data, memory_id, namespace, texts)["keeper"]
    _poll(
        lambda: _listed(data, memory_id, namespace),
        lambda ids: keeper in ids,
        budget_s=60,
        what="the seeded record listed",
    )

    first, second = _absent_id(run_tag + "a"), _absent_id(run_tag + "b")
    resp = data.batch_delete_memory_records(
        memoryId=memory_id,
        records=[{"memoryRecordId": first}, {"memoryRecordId": second}],
    )
    assert resp["successfulRecords"] == [], (
        f"no entry names a record, yet successfulRecords is {resp['successfulRecords']!r}"
    )
    refused = sorted(
        (r["memoryRecordId"], r["status"], r.get("errorCode"), r.get("errorMessage"))
        for r in resp["failedRecords"]
    )
    want = sorted((rid, "FAILED", 404, "Memory record not found") for rid in (first, second))
    assert refused == want, f"failedRecords {refused!r}, expected {want!r}"

    still = data.get_memory_record(memoryId=memory_id, memoryRecordId=keeper)["memoryRecord"]
    assert still["content"]["text"] == texts["keeper"], f"keeper content {still['content']!r}"

    # The legal neighbour: the same call naming the stored record deletes it.
    control_resp = data.batch_delete_memory_records(
        memoryId=memory_id, records=[{"memoryRecordId": keeper}]
    )
    assert control_resp["failedRecords"] == [], f"control refused {control_resp['failedRecords']!r}"
    assert [r["memoryRecordId"] for r in control_resp["successfulRecords"]] == [keeper], (
        f"control successfulRecords {control_resp['successfulRecords']!r}"
    )
    left = _poll(
        lambda: _listed(data, memory_id, namespace),
        lambda ids: keeper not in ids,
        budget_s=60,
        what="the control-deleted record leaves the listing",
    )
    assert left == {}, f"namespace should be empty after the control delete; got {left!r}"
    got = _not_found(lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=keeper))
    want = ("ResourceNotFoundException", "The memory record was not found")
    assert got == want, f"GetMemoryRecord on the deleted record answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
