"""batch-create-memory-records-unknown-strategy-entry-rejected-beside-stored-entry."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-unknown-strategy-entry-rejected-beside-stored-entry"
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


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A batch whose one entry names a strategy the memory lacks refuses only that entry in
    failedRecords, under its requestIdentifier, while the other entry is stored and listed.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    run_tag = ctx.unique_name("t").replace("-", "")
    namespace = f"/partial/{run_tag}/"
    now = dt.datetime.now(dt.timezone.utc)
    kept_text = f"stored entry {run_tag}"
    strategy_id = "absentStrategy-0000000000"
    refused_text = f"refused entry {run_tag}"
    records = [
        {
            "requestIdentifier": "kept-entry",
            "namespaces": [namespace],
            "content": {"text": kept_text},
            "timestamp": now,
        },
        {
            "requestIdentifier": "refused-entry",
            "namespaces": [namespace],
            "content": {"text": refused_text},
            "timestamp": now,
            "memoryStrategyId": strategy_id,
        },
    ]
    resp = _write(data, memory_id, records, budget_s=60)

    ok = resp["successfulRecords"]
    bad = resp["failedRecords"]
    assert [r["requestIdentifier"] for r in ok] == ["kept-entry"], (
        f"successfulRecords should hold only 'kept-entry'; got {ok!r}"
    )
    assert ok[0]["status"] == "SUCCEEDED", f"accepted entry status {ok[0]['status']!r}"
    assert [r["requestIdentifier"] for r in bad] == ["refused-entry"], (
        f"failedRecords should hold only 'refused-entry'; got {bad!r}"
    )
    refused = bad[0]
    got = (refused["status"], refused.get("errorCode"), refused.get("errorMessage"))
    want = (
        "FAILED",
        404,
        f"Memory strategy id: {strategy_id} does not exist for memory {memory_id}.",
    )
    assert got == want, f"refused entry (status, errorCode, errorMessage) {got!r}, expected {want!r}"

    kept_id = ok[0]["memoryRecordId"]
    listed = _poll(
        lambda: _listed(data, memory_id, namespace),
        lambda ids: kept_id in ids,
        budget_s=60,
        what=f"the accepted record under {namespace}",
    )
    assert listed == {kept_id: kept_text}, (
        f"namespace {namespace!r} should list only the accepted record; got {listed!r}"
    )
    record = data.get_memory_record(memoryId=memory_id, memoryRecordId=kept_id)["memoryRecord"]
    assert record["content"]["text"] == kept_text, f"stored content {record['content']!r}"
    assert record["namespaces"] == [namespace], f"stored namespaces {record['namespaces']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
