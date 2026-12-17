"""list-memory-records-filter-on-unindexed-key-refused-indexed-key-selects."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-filter-on-unindexed-key-refused-indexed-key-selects"
GROUP = "metadata-filter"
SERVICES = ["bedrock-agentcore"]

_SHELF = "/orders/notes/"
_GOLD = "Gold member asked for weekend delivery."
_SILVER = "Silver member asked for a paper invoice."


def _equals(key: str, value: str) -> list[dict]:
    return [{"left": {"metadataKey": key}, "operator": "EQUALS_TO", "right": {"metadataValue": {"stringValue": value}}}]


def _note(ident: str, text: str, tier: str) -> dict:
    return {
        "requestIdentifier": ident,
        "namespaces": [_SHELF],
        "content": {"text": text},
        "timestamp": dt.datetime.now(dt.timezone.utc),
        "metadata": {"tier": {"stringValue": tier}, "color": {"stringValue": "red"}},
    }


def _purge(control, memory_id: str) -> None:
    """Remove the memory and confirm GetMemory no longer finds it."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(150):
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the memory was still readable after its delete")


def _active(control, memory_id: str, limit_s: float = 420.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if state == "ACTIVE":
            return
        assert state != "FAILED", "the memory ended 'FAILED'"
        if time.monotonic() > stop:
            raise AssertionError(f"the memory never left {state!r}")
        time.sleep(2)


def _texts(data, memory_id: str, filters: list[dict]) -> list[str]:
    page = data.list_memory_records(memoryId=memory_id, namespace=_SHELF, metadataFilters=filters)
    return sorted(s["content"]["text"] for s in page["memoryRecordSummaries"])


def _rejection(call) -> tuple[str, str]:
    """The refusal's (code, message); an answer fails the check, quoting how many records came back."""
    try:
        page = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"filtering on an unindexed key returned {len(page['memoryRecordSummaries'])} records")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """ListMemoryRecords filters by an indexed metadata key, returning only matching records, and
    refuses a filter on a key the memory does not index, though records carry that key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_filter_").replace("-", "_"),
        description="sim2real- indexed key filtering",
        eventExpiryDuration=7,
        indexedKeys=[{"key": "tier", "type": "STRING"}],
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _purge(control, mid))
    _active(control, memory_id)

    wrote = data.batch_create_memory_records(
        memoryId=memory_id, records=[_note("note-gold", _GOLD, "gold"), _note("note-silver", _SILVER, "silver")]
    )
    assert wrote["failedRecords"] == [], f"writing the two notes failed: {wrote['failedRecords']!r}"
    assert len(wrote["successfulRecords"]) == 2, f"{len(wrote['successfulRecords'])} notes stored, expected 2"

    # Newly written records may reach the filter index a little later.
    gold: list[str] = []
    for _ in range(20):
        gold = _texts(data, memory_id, _equals("tier", "gold"))
        if gold:
            break
        time.sleep(2)
    assert gold == [_GOLD], f"tier = gold selected {gold!r}"
    silver = _texts(data, memory_id, _equals("tier", "silver"))
    assert silver == [_SILVER], f"tier = silver selected {silver!r}"
    bronze = _texts(data, memory_id, _equals("tier", "bronze"))
    assert bronze == [], f"tier = bronze, which no note carries, selected {bronze!r}"

    unindexed = "color"
    answer = _rejection(
        lambda: data.list_memory_records(memoryId=memory_id, namespace=_SHELF, metadataFilters=_equals(unindexed, "red"))
    )
    assert answer == ("ValidationException", f"Filter key '{unindexed}' is not a valid filter key"), (
        f"a filter on unindexed {unindexed!r} answered {answer!r}"
    )

    stored = {
        s["memoryRecordId"]: s["metadata"]["color"]["stringValue"]
        for s in data.list_memory_records(memoryId=memory_id, namespace=_SHELF)["memoryRecordSummaries"]
    }
    assert sorted(stored.values()) == ["red", "red"], f"unfiltered notes carry color values {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
