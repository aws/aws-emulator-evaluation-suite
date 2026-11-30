"""batch-create-memory-records-rejects-unknown-strategy-entry-beside-accepted-one."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-rejects-unknown-strategy-entry-beside-accepted-one"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

NAMESPACE = "/ledger/"

def _wait_active(control, memory_id: str, *, budget_s: float = 420.0) -> None:
    """Poll GetMemory until the memory is ACTIVE; a FAILED memory stops the check at once."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        assert status != "FAILED", "memory settled on 'FAILED', expected 'ACTIVE'"
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {status!r} after {budget_s}s, expected 'ACTIVE'")
        time.sleep(2.0)


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory and wait until GetMemory no longer finds it."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 300.0
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("memory still present 300s after DeleteMemory")
        time.sleep(2.0)


def _own_memory(ctx, control) -> str:
    """A memory with no strategies, owned and torn down by this check; returns its id."""
    name = ctx.unique_name().replace("-", "_")
    created = control.create_memory(
        name=name,
        description="batch record entries",
        eventExpiryDuration=7,
        tags={"check": CHECK},
    )["memory"]
    memory_id = created["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    _wait_active(control, memory_id)
    return memory_id


def _first_batch(fn):
    """Run the first write to a new memory, retrying only while it reports itself not yet active."""
    delay = 1.0
    attempt = 0
    while True:
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            attempt += 1
            if err["Code"] != "ValidationException" or "active" not in err.get("Message", "").lower():
                raise
            if attempt >= 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _listing(data, memory_id: str, namespace: str) -> dict:
    """Every record in ``namespace`` as {memoryRecordId: text}, across all pages."""
    found = {}
    kwargs = {"memoryId": memory_id, "namespace": namespace}
    while True:
        page = data.list_memory_records(**kwargs)
        for summary in page["memoryRecordSummaries"]:
            found[summary["memoryRecordId"]] = summary["content"]["text"]
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _listed_until(data, memory_id: str, namespace: str, want: set, *, budget_s: float = 60.0) -> dict:
    """Poll ListMemoryRecords until every id in ``want`` is listed; return that listing."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _listing(data, memory_id, namespace)
        if want <= set(listed):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListMemoryRecords lists {len(listed)} record(s), still missing {len(want - set(listed))} of {len(want)}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """One BatchCreateMemoryRecords entry naming a strategy the memory lacks fails alone, at
    failedRecords with 404, keyed by its requestIdentifier, while its sibling entry is stored."""
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _own_memory(ctx, control)
    stamp = dt.datetime.now(dt.timezone.utc)
    missing_strategy = "absentstrategy7"

    kept = {"requestIdentifier": "entry-kept", "namespaces": [NAMESPACE],
            "content": {"text": "the courier arrives on tuesdays"}, "timestamp": stamp}
    refused = {"requestIdentifier": "entry-refused", "namespaces": [NAMESPACE],
               "content": {"text": "the courier arrives on fridays"}, "timestamp": stamp,
               "memoryStrategyId": missing_strategy}
    answer = _first_batch(lambda: data.batch_create_memory_records(memoryId=memory_id, records=[kept, refused]))

    ok = answer["successfulRecords"]
    assert [r["requestIdentifier"] for r in ok] == ["entry-kept"], (
        f"successfulRecords requestIdentifiers {[r.get('requestIdentifier') for r in ok]!r}, expected ['entry-kept']"
    )
    assert ok[0]["status"] == "SUCCEEDED", f"accepted entry status {ok[0]['status']!r}, expected 'SUCCEEDED'"
    kept_id = ok[0]["memoryRecordId"]
    assert kept_id.startswith("mem-") and 40 <= len(kept_id) <= 50, (
        f"accepted entry memoryRecordId has shape len={len(kept_id)}, prefix {kept_id[:4]!r}"
    )
    failed = answer["failedRecords"]
    assert len(failed) == 1, f"expected 1 failedRecords entry, got {len(failed)}: {failed!r}"
    got = (failed[0].get("requestIdentifier"), failed[0]["status"], failed[0].get("errorCode"))
    assert got == ("entry-refused", "FAILED", 404), f"refused entry answered {got!r}, expected ('entry-refused', 'FAILED', 404)"
    message = failed[0].get("errorMessage") or ""
    prefix = f"Memory strategy id: {missing_strategy} does not exist for memory "
    assert message.startswith(prefix), f"refused entry errorMessage {message!r}, expected it to start with {prefix!r}"
    assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}\.", message[len(prefix):]), (
        f"refused entry errorMessage ends {message[len(prefix):]!r}, expected a memory id and '.'"
    )

    # Only the accepted entry became a record: the namespace lists exactly that one.
    listed = _listed_until(data, memory_id, NAMESPACE, {kept_id})
    assert listed == {kept_id: kept["content"]["text"]}, (
        f"namespace lists {len(listed)} record(s) with texts {sorted(listed.values())!r}, expected only the accepted text"
    )
    read = data.get_memory_record(memoryId=memory_id, memoryRecordId=kept_id)["memoryRecord"]
    assert read["content"]["text"] == kept["content"]["text"], f"stored text {read['content']['text']!r}"

    # The same entry without the missing strategy is accepted.
    repaired = {k: v for k, v in refused.items() if k != "memoryStrategyId"}
    again = data.batch_create_memory_records(memoryId=memory_id, records=[repaired])
    assert again["failedRecords"] == [], f"repaired entry still failed: {again['failedRecords']!r}"
    assert [r["requestIdentifier"] for r in again["successfulRecords"]] == ["entry-refused"], (
        f"repaired entry answered {again['successfulRecords']!r}"
    )
    repaired_id = again["successfulRecords"][0]["memoryRecordId"]
    listed = _listed_until(data, memory_id, NAMESPACE, {kept_id, repaired_id})
    assert sorted(listed.values()) == sorted([kept["content"]["text"], refused["content"]["text"]]), (
        f"namespace texts after the repair {sorted(listed.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
