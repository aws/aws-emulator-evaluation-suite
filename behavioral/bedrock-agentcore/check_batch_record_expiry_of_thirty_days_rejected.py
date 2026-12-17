"""batch-record-expiry-of-thirty-days-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-record-expiry-of-thirty-days-rejected"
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


def _refused(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the batch was expected to be refused, AWS answered {out!r}")


def _texts_in(data, memory_id: str, space: str) -> list:
    """Sorted content texts of every record ListMemoryRecords reports under ``space``."""
    texts, cursor = [], None
    for _ in range(20):
        extra = {"nextToken": cursor} if cursor else {}
        page = data.list_memory_records(memoryId=memory_id, namespace=space, maxResults=100,
                                        **extra)
        texts.extend(s["content"]["text"] for s in page["memoryRecordSummaries"])
        cursor = page.get("nextToken")
        if not cursor:
            return sorted(texts)
    raise AssertionError("ListMemoryRecords kept paging after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchCreateMemoryRecords refuses a request-level record expiry of 30 days, below the
    31-day minimum, and stores none of its records; the same records at 31 days are stored.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-record-ttl.html
    """
    control = ctx.client("bedrock-agentcore-control")
    # The SDK checks the minimum itself; the request must reach the service to be graded.
    data = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    memory_id = _active_memory(ctx, control)
    space = f"/sim2real/{uuid.uuid4().hex[:12]}/"
    when = dt.datetime.now(dt.timezone.utc)
    records = [{"requestIdentifier": "short", "namespaces": [space],
                "content": {"text": "orders oat milk"}, "timestamp": when}]

    code, message = _refused(lambda: _write(
        data, memoryId=memory_id, records=records,
        recordExpirySpecification={"recordExpiryDurationDays": _DAYS - 1}))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'recordExpirySpecification.recordExpiryDurationDays'"
        f" failed to satisfy constraint: Member must have value greater than or equal to {_DAYS}",
    ), (
        f"a {_DAYS - 1}-day record expiry was answered {(code, message)!r}")

    stored = _write(data, memoryId=memory_id, records=records,
                    recordExpirySpecification={"recordExpiryDurationDays": _DAYS})
    assert stored["failedRecords"] == [], f"the {_DAYS}-day batch failed {stored['failedRecords']!r}"
    assert [r["requestIdentifier"] for r in stored["successfulRecords"]] == ["short"], (
        f"the {_DAYS}-day batch stored {stored['successfulRecords']!r}")

    limit = time.monotonic() + 60
    texts = _texts_in(data, memory_id, space)
    while texts != ["orders oat milk"] and time.monotonic() < limit:
        time.sleep(2)
        texts = _texts_in(data, memory_id, space)
    assert texts == ["orders oat milk"], (
        f"the namespace holds {texts!r}; only the {_DAYS}-day write should have stored one record")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
