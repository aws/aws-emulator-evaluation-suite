"""batch-update-memory-records-string-list-member-over-64-chars-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-memory-records-string-list-member-over-64-chars-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

SHELF_NS = "/shelf/relabel/"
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
        name=name, eventExpiryDuration=7, description="sim2real list member update bound",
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
    """BatchUpdateMemoryRecords rewrites a record's stringListValue to a 64-character member, and
    refuses a 65-character member with ValidationException, leaving the stored list as it was.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    seeded = _write_once_active(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry("seed", SHELF_NS, ["seed-label"])]))
    assert seeded["failedRecords"] == [], f"seed entry failed: {seeded['failedRecords']!r}"
    record_id = seeded["successfulRecords"][0]["memoryRecordId"]

    def _update(members: list[str]):
        return data.batch_update_memory_records(memoryId=memory_id, records=[{
            "memoryRecordId": record_id,
            "timestamp": dt.datetime.now(dt.timezone.utc),
            "metadata": {LABEL_KEY: {"stringListValue": members}},
        }])

    def _stored_members() -> list[str] | None:
        rec = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
        return rec.get("metadata", {}).get(LABEL_KEY, {}).get("stringListValue")

    at_limit = ["q" * 64]
    updated = _update(at_limit)
    assert updated["failedRecords"] == [], f"64-character update failed: {updated['failedRecords']!r}"
    assert [(r["memoryRecordId"] == record_id, r["status"]) for r in updated["successfulRecords"]] == [
        (True, "SUCCEEDED")], f"update answered {updated['successfulRecords']!r}"
    stop = time.monotonic() + 60.0
    while (got := _stored_members()) != at_limit:
        assert time.monotonic() < stop, (
            f"stored member lengths {[len(m) for m in got or []]!r} 60s after the update, expected [64]"
        )
        time.sleep(1.0)

    code, message = _refusal(lambda: _update(["q" * 65]))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at "
        f"'records.1.member.metadata.{LABEL_KEY}.member.stringListValue' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or equal "
        "to 64, Member must have length greater than or equal to 1, Member must satisfy regular "
        "expression pattern: [a-zA-Z0-9\\s._:/=+@-]*]",
    ), f"65-character update answered {(code, message)!r}"

    for _ in range(3):
        got = _stored_members()
        assert got == at_limit, f"after the refused update the member lengths are {[len(m) for m in got or []]!r}"
        time.sleep(1.0)
    assert _ids_in(data, memory_id, SHELF_NS) == [record_id], "namespace no longer lists exactly the one record"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
