"""batch-create-memory-records-all-entries-refused-still-answers."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-all-entries-refused-still-answers"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_READY_TIMEOUT_S = 300
_DELETE_TIMEOUT_S = 600
_NAMESPACE = "/support/tickets"
_UNKNOWN_STRATEGY = "noSuchStrategy01"
# A minted memory record id is "mem-" followed by a lowercase UUID.
_RECORD_ID_RE = re.compile(r"mem-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# A memory id is its name followed by "-" and a 10-character alphanumeric suffix.
_MEMORY_SUFFIX = r"-[A-Za-z0-9]{10}"


def _drop_memory(control, memory_id: str, timeout_s: float = _DELETE_TIMEOUT_S) -> None:
    """DeleteMemory, then poll GetMemory until it answers not-found."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory not deleted within {timeout_s}s")
        time.sleep(2)


def _active_memory(ctx, control) -> str:
    name = "sim2real_" + uuid.uuid4().hex[:24]
    memory = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    assert re.fullmatch(re.escape(name) + _MEMORY_SUFFIX, memory_id), (
        f"memory id is not the name plus a 10-character suffix: {len(memory_id)} chars"
    )
    deadline = time.monotonic() + _READY_TIMEOUT_S
    while memory["status"] != "ACTIVE":
        assert memory["status"] == "CREATING", f"memory reached {memory['status']!r}, not ACTIVE"
        assert time.monotonic() < deadline, "memory did not become ACTIVE in time"
        time.sleep(2)
        memory = control.get_memory(memoryId=memory_id)["memory"]
    return memory_id


def _batch_create(data, memory_id: str, records: list[dict]) -> dict:
    """BatchCreateMemoryRecords, retried while a fresh memory's data plane still refuses writes."""
    for attempt in range(10):
        try:
            return data.batch_create_memory_records(memoryId=memory_id, records=records)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "ResourceNotFoundException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    raise AssertionError("unreachable")


def _texts_in_namespace(data, memory_id: str) -> list[str]:
    texts: list[str] = []
    kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE}
    while True:
        page = data.list_memory_records(**kwargs)
        texts += [s["content"]["text"] for s in page["memoryRecordSummaries"]]
        if not page.get("nextToken"):
            return texts
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchCreateMemoryRecords call whose every entry is refused still answers 201, lists each
    entry in failedRecords under its requestIdentifier with its own code, and stores nothing.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)
    now = dt.datetime.now(dt.timezone.utc)

    refused = _batch_create(data, memory_id, [
        {"requestIdentifier": "no-namespace", "namespaces": [],
         "content": {"text": "refused: ticket without namespace"}, "timestamp": now},
        {"requestIdentifier": "bad-strategy", "namespaces": [_NAMESPACE],
         "memoryStrategyId": _UNKNOWN_STRATEGY,
         "content": {"text": "refused: ticket for unknown strategy"}, "timestamp": now},
    ])
    status = refused["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 201, f"expected the all-refused batch to answer 201, got {status}"
    assert refused["successfulRecords"] == [], (
        f"expected no successful entries, got {len(refused['successfulRecords'])}"
    )
    by_request = {r.get("requestIdentifier"): r for r in refused["failedRecords"]}
    assert len(refused["failedRecords"]) == 2 and set(by_request) == {"no-namespace", "bad-strategy"}, (
        f"expected both entries in failedRecords, got requestIdentifiers {sorted(map(str, by_request))!r}"
    )
    empty_ns = by_request["no-namespace"]
    got = (empty_ns["status"], empty_ns.get("errorCode"), empty_ns.get("errorMessage"))
    assert got == ("FAILED", 400, "Namespaces list cannot be empty. At least one namespace is required."), (
        f"unexpected refusal for the entry with no namespace: {got!r}"
    )
    strategy = by_request["bad-strategy"]
    got = (strategy["status"], strategy.get("errorCode"))
    assert got == ("FAILED", 404), f"unexpected refusal for the unknown strategy: {got!r}"
    # The message names the strategy and a memory id; the id is graded by shape, not by value.
    msg = strategy.get("errorMessage") or ""
    form = (
        rf"Memory strategy id: {re.escape(_UNKNOWN_STRATEGY)} does not exist for memory "
        rf"sim2real_[0-9a-f]{{24}}{_MEMORY_SUFFIX}\."
    )
    assert re.fullmatch(form, msg), f"unknown-strategy message not in the expected form ({len(msg)} chars)"

    # The legal neighbours of both refused entries are accepted.
    accepted = _batch_create(data, memory_id, [
        {"requestIdentifier": "no-namespace", "namespaces": [_NAMESPACE],
         "content": {"text": "accepted: ticket with namespace"}, "timestamp": now},
        {"requestIdentifier": "bad-strategy", "namespaces": [_NAMESPACE],
         "content": {"text": "accepted: ticket without strategy"}, "timestamp": now},
    ])
    assert accepted["failedRecords"] == [], f"control entries refused: {accepted['failedRecords']!r}"
    ids = sorted(r["requestIdentifier"] for r in accepted["successfulRecords"])
    assert ids == ["bad-strategy", "no-namespace"], f"expected both control entries stored, got {ids!r}"
    misshapen = sorted(
        r["requestIdentifier"] for r in accepted["successfulRecords"]
        if not _RECORD_ID_RE.fullmatch(r["memoryRecordId"])
    )
    assert misshapen == [], f"minted record ids not shaped mem-<uuid> for {misshapen!r}"

    # Once the listing shows both controls, it must show nothing from the refused batch.
    want = {"accepted: ticket with namespace", "accepted: ticket without strategy"}
    deadline = time.monotonic() + 90
    texts = _texts_in_namespace(data, memory_id)
    while not want <= set(texts):
        assert time.monotonic() < deadline, f"control records never listed; saw {sorted(texts)!r}"
        time.sleep(2)
        texts = _texts_in_namespace(data, memory_id)
    leaked = sorted(t for t in texts if t.startswith("refused:"))
    assert leaked == [], f"refused entries were stored anyway: {leaked!r}"
    assert sorted(texts) == sorted(want), f"expected exactly the two controls listed, got {sorted(texts)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
