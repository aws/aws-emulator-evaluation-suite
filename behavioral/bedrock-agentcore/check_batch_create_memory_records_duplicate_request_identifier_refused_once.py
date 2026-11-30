"""batch-create-memory-records-duplicate-request-identifier-refused-once."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-duplicate-request-identifier-refused-once"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

_UP_TIMEOUT_S = 300
_DOWN_TIMEOUT_S = 600
_NAMESPACE = "/recipes/drafts"
# A minted memory record id is "mem-" followed by a lowercase UUID.
_RECORD_ID_RE = re.compile(r"mem-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _destroy(control, memory_id: str, timeout_s: float = _DOWN_TIMEOUT_S) -> None:
    """DeleteMemory and wait for GetMemory's not-found."""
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
            raise AssertionError(f"memory still readable {timeout_s}s after DeleteMemory")
        time.sleep(2)


def _provision(ctx, control) -> str:
    name = "sim2real_" + uuid.uuid4().hex[:24]
    out = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = out["id"]
    ctx.on_cleanup(lambda mid=memory_id: _destroy(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[A-Za-z0-9]{10}", memory_id), (
        f"memory id is not the name plus a 10-character suffix: {len(memory_id)} chars"
    )
    deadline = time.monotonic() + _UP_TIMEOUT_S
    while out["status"] != "ACTIVE":
        assert out["status"] == "CREATING", f"memory status {out['status']!r}, expected ACTIVE"
        assert time.monotonic() < deadline, "memory not ACTIVE before the deadline"
        time.sleep(2)
        out = control.get_memory(memoryId=memory_id)["memory"]
    return memory_id


def _listed(data, memory_id: str) -> dict[str, str]:
    """Every record id in the namespace mapped to its text."""
    found: dict[str, str] = {}
    kwargs = {"memoryId": memory_id, "namespace": _NAMESPACE}
    while True:
        page = data.list_memory_records(**kwargs)
        found.update({s["memoryRecordId"]: s["content"]["text"] for s in page["memoryRecordSummaries"]})
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two BatchCreateMemoryRecords entries sharing a requestIdentifier store one record: the other
    is refused 409 in failedRecords, and a distinct entry in the same batch is stored as usual.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _provision(ctx, control)
    now = dt.datetime.now(dt.timezone.utc)
    pair = {"pancakes need two eggs", "pancakes need one egg"}
    records = [
        {"requestIdentifier": "draft-a", "namespaces": [_NAMESPACE],
         "content": {"text": "pancakes need two eggs"}, "timestamp": now},
        {"requestIdentifier": "draft-a", "namespaces": [_NAMESPACE],
         "content": {"text": "pancakes need one egg"}, "timestamp": now},
        {"requestIdentifier": "draft-b", "namespaces": [_NAMESPACE],
         "content": {"text": "waffles need a hot iron"}, "timestamp": now},
    ]
    # A memory that has just turned ACTIVE can briefly refuse data-plane writes.
    for attempt in range(10):
        try:
            resp = data.batch_create_memory_records(memoryId=memory_id, records=records)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "ResourceNotFoundException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 201, f"expected the batch to answer 201, got {status}"

    ok = sorted(r["requestIdentifier"] for r in resp["successfulRecords"])
    assert ok == ["draft-a", "draft-b"], f"expected one success per distinct identifier, got {ok!r}"
    refusals = [(r.get("requestIdentifier"), r["status"], r.get("errorCode"), r.get("errorMessage"))
                for r in resp["failedRecords"]]
    assert refusals == [("draft-a", "FAILED", 409, "Duplicate request identifier: draft-a")], (
        f"expected exactly the repeated identifier refused 409, got {refusals!r}"
    )
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in resp["successfulRecords"]}
    misshapen = sorted(k for k, v in ids.items() if not _RECORD_ID_RE.fullmatch(v))
    assert misshapen == [], f"minted record ids not shaped mem-<uuid> for {misshapen!r}"
    kept = data.get_memory_record(memoryId=memory_id, memoryRecordId=ids["draft-a"])["memoryRecord"]
    assert kept["content"]["text"] in pair, (
        f"the stored duplicate holds neither submitted text: {kept['content']['text']!r}"
    )

    # The namespace converges on exactly two records: one per distinct identifier.
    want = {ids["draft-a"]: kept["content"]["text"], ids["draft-b"]: "waffles need a hot iron"}
    deadline = time.monotonic() + 90
    seen = _listed(data, memory_id)
    while not set(want) <= set(seen):
        assert time.monotonic() < deadline, f"stored records never listed; saw {len(seen)} records"
        time.sleep(2)
        seen = _listed(data, memory_id)
    assert seen == want, (
        f"expected exactly one record per identifier, got texts {sorted(seen.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
