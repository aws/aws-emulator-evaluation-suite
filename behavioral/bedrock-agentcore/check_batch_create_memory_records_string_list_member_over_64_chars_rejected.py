"""batch-create-memory-records-string-list-member-over-64-chars-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-string-list-member-over-64-chars-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

AT_LIMIT_NS = "/shelf/at-limit/"
OVER_LIMIT_NS = "/shelf/over-limit/"
LABEL_KEY = "labels"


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
        name=name, eventExpiryDuration=7, description="sim2real list member bound",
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
    """BatchCreateMemoryRecords stores a stringListValue member of exactly 64 characters and reads
    it back unchanged, and refuses a 65-character member with ValidationException, storing nothing.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    at_limit = ["k" * 64, "short-label"]
    accepted = _write_once_active(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry("at-limit", AT_LIMIT_NS, at_limit)]))
    assert accepted["failedRecords"] == [], f"64-character member entry failed: {accepted['failedRecords']!r}"
    done = accepted["successfulRecords"]
    assert [(r["requestIdentifier"], r["status"]) for r in done] == [("at-limit", "SUCCEEDED")], (
        f"successfulRecords {[(r.get('requestIdentifier'), r.get('status')) for r in done]!r}, "
        "expected [('at-limit', 'SUCCEEDED')]"
    )
    record_id = done[0]["memoryRecordId"]
    stored = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    got_members = stored.get("metadata", {}).get(LABEL_KEY, {}).get("stringListValue")
    assert got_members == at_limit, (
        f"stored stringListValue has lengths {[len(m) for m in got_members or []]!r}, expected [64, 11]"
    )

    # The positive record is listed before the refused namespace is read, so the read is not early.
    started = time.monotonic()
    while record_id not in _ids_in(data, memory_id, AT_LIMIT_NS):
        assert time.monotonic() - started < 60.0, "accepted record not listed in its namespace after 60s"
        time.sleep(1.0)
    listed_after = time.monotonic() - started

    over = ["k" * 65, "short-label"]
    code, message = _refusal(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry("over-limit", OVER_LIMIT_NS, over)]))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at "
        f"'records.1.member.metadata.{LABEL_KEY}.member.stringListValue' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or equal "
        "to 64, Member must have length greater than or equal to 1, Member must satisfy regular "
        "expression pattern: [a-zA-Z0-9\\s._:/=+@-]*]",
    ), f"65-character member answered {(code, message)!r}"

    window = max(10.0, 3.0 * listed_after)
    stop = time.monotonic() + window
    while True:
        leaked = _ids_in(data, memory_id, OVER_LIMIT_NS)
        assert leaked == [], f"refused entry's namespace lists {len(leaked)} record(s), expected none"
        if time.monotonic() >= stop:
            break
        time.sleep(2.0)
    assert _ids_in(data, memory_id, AT_LIMIT_NS) == [record_id], "at-limit namespace no longer lists only its record"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
