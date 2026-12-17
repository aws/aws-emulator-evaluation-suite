"""batch-create-memory-records-string-list-of-six-items-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-string-list-of-six-items-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

FIVE_NS = "/bins/five/"
SIX_NS = "/bins/six/"
LABEL_KEY = "bins"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"call was expected to be refused but returned {answer!r}")


def _drop_memory(control, memory_id: str) -> None:
    """DeleteMemory, then read GetMemory until it answers not-found; any other failure raises."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 300.0
    while time.monotonic() < stop:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("GetMemory still finds the memory 300s after DeleteMemory")


def _new_memory(ctx, control) -> str:
    """A strategy-less memory this check owns, ACTIVE before it is returned."""
    name = ctx.unique_name("sim2real_lim").replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, description="sim2real list item count bound",
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    stop = time.monotonic() + 420.0
    while True:
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if state == "ACTIVE":
            return memory_id
        assert state != "FAILED", f"memory reached {state!r}, expected 'ACTIVE'"
        assert time.monotonic() < stop, f"memory still {state!r} after 420s, expected 'ACTIVE'"
        time.sleep(2.0)


def _write_once_active(fn):
    """Issue the first record write, retrying a bounded number of times while it says not active."""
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
        time.sleep(min(2.0 ** attempt, 8.0))


def _ids_in(data, memory_id: str, namespace: str) -> list[str]:
    """Every memoryRecordId ListMemoryRecords returns for ``namespace``, all pages."""
    ids: list[str] = []
    req = {"memoryId": memory_id, "namespace": namespace}
    while True:
        page = data.list_memory_records(**req)
        ids.extend(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        if not page.get("nextToken"):
            return ids
        req["nextToken"] = page["nextToken"]


def _entry(ident: str, namespace: str, members: list[str]) -> dict:
    return {
        "requestIdentifier": ident,
        "namespaces": [namespace],
        "content": {"text": f"shelf label entry {ident}"},
        "timestamp": dt.datetime.now(dt.timezone.utc),
        "metadata": {LABEL_KEY: {"stringListValue": members}},
    }


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchCreateMemoryRecords stores a stringListValue of five items in order, and refuses one of
    six items with ValidationException, storing nothing for that entry.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    five = ["bin-e", "bin-a", "bin-d", "bin-b", "bin-c"]
    accepted = _write_once_active(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry("five-items", FIVE_NS, five)]))
    assert accepted["failedRecords"] == [], f"five-item entry failed: {accepted['failedRecords']!r}"
    done = accepted["successfulRecords"]
    assert [(r["requestIdentifier"], r["status"]) for r in done] == [("five-items", "SUCCEEDED")], (
        f"successfulRecords {[(r.get('requestIdentifier'), r.get('status')) for r in done]!r}"
    )
    record_id = done[0]["memoryRecordId"]
    stored = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    got = stored.get("metadata", {}).get(LABEL_KEY, {}).get("stringListValue")
    assert got == five, f"stored stringListValue {got!r}, expected {five!r}"

    started = time.monotonic()
    while record_id not in _ids_in(data, memory_id, FIVE_NS):
        assert time.monotonic() - started < 60.0, "five-item record not listed in its namespace after 60s"
        time.sleep(1.0)
    listed_after = time.monotonic() - started

    six = five + ["bin-f"]
    code, message = _refusal(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry("six-items", SIX_NS, six)]))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at "
        f"'records.1.member.metadata.{LABEL_KEY}.member.stringListValue' failed to satisfy "
        "constraint: Member must have length less than or equal to 5",
    ), f"six-item list answered {(code, message)!r}"

    window = max(10.0, 3.0 * listed_after)
    stop = time.monotonic() + window
    while True:
        leaked = _ids_in(data, memory_id, SIX_NS)
        assert leaked == [], f"refused entry's namespace lists {len(leaked)} record(s), expected none"
        if time.monotonic() >= stop:
            break
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
