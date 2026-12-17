"""batch-record-expiry-applies-to-every-record-in-request."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-record-expiry-applies-to-every-record-in-request"
GROUP = "memory-record-expiry"
SERVICES = ["bedrock-agentcore"]

_DAYS = 31


def _gone_ok(undo, *gone_codes: str):
    """Cleanup wrapper: the listed not-found codes pass, every other failure raises."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it leaves CREATING, then wait up to 600 s until it reads absent."""
    limit = time.monotonic() + 600
    asked, pause = False, 2.0
    while time.monotonic() < limit:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "DELETING"):
            control.delete_memory(memoryId=memory_id)
            asked = True
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError(f"memory still present 600 s into its teardown (deleted={asked})")


def _active_memory(ctx, control) -> str:
    """A tagged memory with no strategies, polled for at most 300 s until ACTIVE."""
    name = "sim2realttl" + uuid.uuid4().hex[:20]
    memory = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})["memory"]
    memory_id = memory["id"]
    # A memory id is its name, a hyphen and ten alphanumerics.
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"CreateMemory returned a {len(memory_id)}-character id of another shape")
    ctx.on_cleanup(_gone_ok(lambda mid=memory_id: _drop_memory(control, mid),
                            "ResourceNotFoundException"))
    limit = time.monotonic() + 300
    status, pause = memory["status"], 2.0
    while status == "CREATING" and time.monotonic() < limit:
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert status == "ACTIVE", f"the new memory settled {status!r}"
    return memory_id


def _write(data, **request) -> dict:
    """BatchCreateMemoryRecords, retried at most 10 times while a fresh memory refuses writes."""
    for attempt in range(10):
        try:
            return data.batch_create_memory_records(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "not active" not in err["Message"]:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the ACTIVE memory refused writes as not active for 10 attempts")


def _read(data, memory_id: str, record_id: str) -> dict:
    """GetMemoryRecord, polled for at most 60 s until the record is readable."""
    limit = time.monotonic() + 60
    while True:
        try:
            return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)[
                "memoryRecord"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > limit:
                raise
        time.sleep(2)


def _stored_ids(answer: dict) -> dict:
    """requestIdentifier -> memoryRecordId of a batch answer that stored every record."""
    assert answer["failedRecords"] == [], f"the batch reported failures {answer['failedRecords']!r}"
    stored = {r["requestIdentifier"]: r["memoryRecordId"] for r in answer["successfulRecords"]}
    for ident, rid in stored.items():
        assert re.fullmatch(r"mem-[a-zA-Z0-9_-]{36,46}", rid), (
            f"record {ident!r} got a {len(rid)}-character memoryRecordId of another shape")
    return stored


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A recordExpirySpecification on BatchCreateMemoryRecords gives every record of that request
    an expiresAt the set days after it was created, whatever its timestamp; a request without one
    stores a record that never expires.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-record-ttl.html
    """
    control, data = ctx.client("bedrock-agentcore-control"), ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)
    space = f"/sim2real/{uuid.uuid4().hex[:12]}/"
    now = dt.datetime.now(dt.timezone.utc)

    def record(ident: str, text: str, when: dt.datetime) -> dict:
        return {"requestIdentifier": ident, "namespaces": [space], "content": {"text": text},
                "timestamp": when}

    expiring = _stored_ids(_write(
        data, memoryId=memory_id,
        records=[record("fresh", "prefers aisle seats", now),
                 record("backdated", "flies on tuesdays", now - dt.timedelta(days=10))],
        recordExpirySpecification={"recordExpiryDurationDays": _DAYS}))
    assert sorted(expiring) == ["backdated", "fresh"], f"the batch stored {sorted(expiring)!r}"
    lasting = _stored_ids(_write(
        data, memoryId=memory_id, records=[record("lasting", "likes window views", now)]))
    assert sorted(lasting) == ["lasting"], f"the batch without expiry stored {sorted(lasting)!r}"

    views = {ident: _read(data, memory_id, rid)
             for ident, rid in {**expiring, **lasting}.items()}
    for ident in ("fresh", "backdated"):
        seen = views[ident]
        assert seen.get("expiresAt") is not None, f"record {ident!r} of the expiring batch has no expiresAt"
        # expiresAt is served to the second; createdAt to the millisecond.
        drift = seen["expiresAt"] - (seen["createdAt"] + dt.timedelta(days=_DAYS))
        assert abs(drift) < dt.timedelta(seconds=1), (
            f"record {ident!r} expires {drift!r} away from {_DAYS} days after its createdAt")
    assert "expiresAt" not in views["lasting"], (
        f"the record written without an expiry reads expiresAt {views['lasting']['expiresAt']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
