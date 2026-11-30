"""list-memory-records-without-namespace-scope-rejected."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-without-namespace-scope-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_SCOPE = "/scope/desk"
_MEMORY_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_RECORD_ID = re.compile(r"^mem-[a-zA-Z0-9-_]*$")


def _memory_name(ctx) -> str:
    return ctx.unique_name("sim2real_lmrscope").replace("-", "_")[:48]


def _assert_memory_id(memory_id: str) -> None:
    assert len(memory_id) >= 12 and _MEMORY_ID.match(memory_id), (
        f"CreateMemory returned an id of length {len(memory_id)} outside the MemoryId pattern"
    )


def _assert_record_id(record_id: str) -> None:
    assert 40 <= len(record_id) <= 50 and _RECORD_ID.match(record_id), (
        f"a memoryRecordId of length {len(record_id)} is outside the MemoryRecordId shape"
    )


def _retire_memory(control, memory_id: str) -> None:
    """Delete the memory and wait until GetMemory no longer finds it."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 240.0
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory {memory_id!r} still readable 240 s after DeleteMemory")
        time.sleep(2.0)


def _wait_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 300.0
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"memory left CREATING for {status!r}, expected ACTIVE"
        if time.monotonic() > deadline:
            raise AssertionError("memory still CREATING after 300 s")
        time.sleep(2.0)


def _put_one(data, memory_id: str) -> str:
    record = {
        "requestIdentifier": "desk1",
        "namespaces": [_SCOPE],
        "content": {"text": "The standing desk is booked on Thursdays."},
        "timestamp": _dt.datetime.now(_dt.timezone.utc),
    }
    delay = 1.0
    for attempt in range(8):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=[record])
            break
        except ClientError as exc:
            # A just-ACTIVE memory can still refuse writes as not active for a short while.
            if "not active" not in exc.response["Error"].get("Message", "") or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    assert out["failedRecords"] == [], f"the record was refused: {out['failedRecords']!r}"
    record_id = out["successfulRecords"][0]["memoryRecordId"]
    _assert_record_id(record_id)
    return record_id


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMemoryRecords naming neither namespace nor namespacePath is refused, while the same
    listing scoped by namespace or by namespacePath returns the record just written.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=3, tags={"sim2real": CHECK}
    )
    memory_id = created["memory"]["id"]
    _assert_memory_id(memory_id)
    ctx.on_cleanup(lambda mid=memory_id: _retire_memory(control, mid))
    _wait_active(control, memory_id)
    record_id = _put_one(data, memory_id)

    deadline = time.monotonic() + 120.0
    while True:
        exact = data.list_memory_records(memoryId=memory_id, namespace=_SCOPE, maxResults=10)
        if [r["memoryRecordId"] for r in exact["memoryRecordSummaries"]] == [record_id]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"namespace={_SCOPE} never listed only the new record: {exact!r}")
        time.sleep(2.0)

    code, message = _refusal(lambda: data.list_memory_records(memoryId=memory_id, maxResults=10))
    assert (code, message) == (
        "ValidationException",
        "At least one of 'namespace' or 'namespacePath' must be provided",
    ), f"a listing with no namespace scope gave {code!r}: {message!r}"

    by_path = data.list_memory_records(memoryId=memory_id, namespacePath="/scope", maxResults=10)
    got = [r["memoryRecordId"] for r in by_path["memoryRecordSummaries"]]
    assert got == [record_id], f"namespacePath=/scope listed {len(got)} records, expected the 1 written"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
