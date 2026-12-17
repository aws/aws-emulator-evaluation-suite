"""memory-record-twenty-metadata-entries-stored-twenty-one-refused."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-record-twenty-metadata-entries-stored-twenty-one-refused"
GROUP = "record-metadata"
SERVICES = ["bedrock-agentcore"]

_FOLDER = "/warehouse/stock/"


def _fields(n: int) -> dict:
    """``n`` metadata entries f01..fNN with matching string values."""
    return {f"f{i:02d}": {"stringValue": f"shelf {i}"} for i in range(1, n + 1)}


def _entry(ident: str, text: str, n: int) -> dict:
    return {
        "requestIdentifier": ident,
        "namespaces": [_FOLDER],
        "content": {"text": text},
        "timestamp": dt.datetime.now(dt.timezone.utc),
        "metadata": _fields(n),
    }


def _gone(control, memory_id: str) -> None:
    """Delete the memory and read until it is not found."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + 300
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("memory still present 300 s after its delete")
        time.sleep(2)


def _ready(control, memory_id: str) -> None:
    end = time.monotonic() + 420
    while True:
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if state == "ACTIVE":
            return
        assert state != "FAILED", "the memory became 'FAILED'"
        if time.monotonic() > end:
            raise AssertionError(f"the memory is still {state!r}")
        time.sleep(2)


def _error(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check with what it returned."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"the 21-entry write was accepted: {len(got['successfulRecords'])} stored, "
        f"{len(got['failedRecords'])} failed"
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A memory record carries up to 20 user-supplied metadata entries, all read back; a record with
    21 entries refuses the whole batch and stores nothing.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_recmeta_").replace("-", "_"),
        description="sim2real- record metadata bound",
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _gone(control, mid))
    _ready(control, memory_id)

    first = data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry("pallet-20", "Pallet A sits on aisle four.", 20)]
    )
    assert first["failedRecords"] == [], f"the 20-entry record failed: {first['failedRecords']!r}"
    (stored,) = first["successfulRecords"]
    assert stored["status"] == "SUCCEEDED", f"the 20-entry record reports {stored['status']!r}"

    read = data.get_memory_record(memoryId=memory_id, memoryRecordId=stored["memoryRecordId"])["memoryRecord"]
    kept = {k: v["stringValue"] for k, v in read["metadata"].items() if k.startswith("f")}
    assert kept == {f"f{i:02d}": f"shelf {i}" for i in range(1, 21)}, f"GetMemoryRecord metadata {kept!r}"

    answer = _error(
        lambda: data.batch_create_memory_records(
            memoryId=memory_id, records=[_entry("pallet-21", "Pallet B sits on aisle nine.", 21)]
        )
    )
    bound = (
        "1 validation error detected: Value at 'records.1.member.metadata' failed to satisfy "
        "constraint: Member must have length less than or equal to 20"
    )
    assert answer == ("ValidationException", bound), f"21 metadata entries answered {answer!r}"

    # The listing may trail the write; wait for the accepted record before judging the refused one.
    texts: list[str] = []
    for _ in range(15):
        listed = data.list_memory_records(memoryId=memory_id, namespace=_FOLDER)["memoryRecordSummaries"]
        texts = sorted(s["content"]["text"] for s in listed)
        if "Pallet A sits on aisle four." in texts:
            break
        time.sleep(2)
    assert texts == ["Pallet A sits on aisle four."], f"the namespace holds records {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
