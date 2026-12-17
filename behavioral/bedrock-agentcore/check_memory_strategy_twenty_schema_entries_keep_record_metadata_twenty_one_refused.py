"""memory-strategy-twenty-schema-entries-keep-record-metadata-twenty-one-refused."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-strategy-twenty-schema-entries-keep-record-metadata-twenty-one-refused"
GROUP = "metadata-schema"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control"]

_SPACE = "/catalog/items/"


def _schema(count: int) -> list[dict]:
    """``count`` STRING schema entries named attr00, attr01, ..."""
    return [
        {
            "key": f"attr{i:02d}",
            "type": "STRING",
            "extractionConfig": {"llmExtractionConfig": {"definition": f"Catalog attribute number {i}."}},
        }
        for i in range(count)
    ]


def _strategy(count: int) -> list[dict]:
    return [
        {
            "semanticMemoryStrategy": {
                "name": "catalogFacts",
                "namespaceTemplates": [_SPACE],
                "memoryRecordSchema": {"metadataSchema": _schema(count)},
            }
        }
    ]


def _refused_create(ctx, control, **request) -> tuple[str, str]:
    """Code and message CreateMemory is refused with; a memory it creates is torn down, then fails."""
    try:
        made = control.create_memory(**request)["memory"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda mid=made["id"]: _drop_memory(control, mid))
    raise AssertionError(f"CreateMemory was expected to be refused, got a {made['status']!r} memory")


def _until_active(control, memory_id: str, budget_s: float = 480.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] == "ACTIVE":
            return memory
        assert memory["status"] != "FAILED", "memory reached 'FAILED' instead of 'ACTIVE'"
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {memory['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory, then wait until GetMemory reports it gone."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("memory still readable 300s after DeleteMemory")


def _memory_ids(control) -> set[str]:
    ids: set[str] = set()
    token = None
    for _ in range(30):
        req = {"maxResults": 100}
        if token:
            req["nextToken"] = token
        page = control.list_memories(**req)
        ids |= {m["id"] for m in page["memories"]}
        token = page.get("nextToken")
        if not token:
            return ids
    return ids


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A memory strategy accepts 20 metadata schema entries, and a record written under it keeps all
    20 keys; a strategy declaring 21 entries is refused and creates no memory.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    kept_name = ctx.unique_name("sim2real_schema_ok_").replace("-", "_")
    created = control.create_memory(
        name=kept_name,
        description="sim2real- twenty metadata schema entries",
        eventExpiryDuration=7,
        memoryStrategies=_strategy(20),
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = created["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    assert re.fullmatch(re.escape(kept_name) + r"-[A-Za-z0-9]{10}", memory_id), (
        f"CreateMemory minted an id of {len(memory_id)} chars not shaped '<name>-<10 alphanumerics>'"
    )
    memory = _until_active(control, memory_id)

    strategies = memory["strategies"]
    assert len(strategies) == 1, f"memory lists {len(strategies)} strategies, expected 1"
    strategy_id = strategies[0]["strategyId"]
    declared = [e["key"] for e in strategies[0]["memoryRecordSchema"]["metadataSchema"]]
    assert declared == [f"attr{i:02d}" for i in range(20)], f"GetMemory lists schema keys {declared!r}"

    metadata = {f"attr{i:02d}": {"stringValue": f"value {i}"} for i in range(20)}
    out = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[
            {
                "requestIdentifier": "item-one",
                "namespaces": [_SPACE],
                "content": {"text": "The lamp ships in a recycled cardboard box."},
                "timestamp": dt.datetime.now(dt.timezone.utc),
                "memoryStrategyId": strategy_id,
                "metadata": metadata,
            }
        ],
    )
    assert len(out["successfulRecords"]) == 1 and not out["failedRecords"], (
        f"batch write answered failed={out['failedRecords']!r}"
    )
    record_id = out["successfulRecords"][0]["memoryRecordId"]

    stored = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    got = {k: v.get("stringValue") for k, v in stored["metadata"].items() if k.startswith("attr")}
    assert got == {f"attr{i:02d}": f"value {i}" for i in range(20)}, f"stored record metadata {got!r}"

    refused_name = ctx.unique_name("sim2real_schema_no_").replace("-", "_")
    before = _memory_ids(control)
    assert memory_id in before, "ListMemories does not list the accepted memory"
    answer = _refused_create(
        ctx,
        control,
        name=refused_name,
        description="sim2real- twenty-one metadata schema entries",
        eventExpiryDuration=7,
        memoryStrategies=_strategy(21),
        tags={"sim2real": CHECK},
    )
    expected = (
        "1 validation error detected: Value at 'memoryStrategies.1.member.semanticMemoryStrategy"
        ".memoryRecordSchema.metadataSchema' failed to satisfy constraint: Member must have length "
        "less than or equal to 20"
    )
    assert answer == ("ValidationException", expected), f"21 schema entries answered {answer!r}"

    after = _memory_ids(control)
    assert memory_id in after, "ListMemories no longer lists the accepted memory"
    refused_id = re.compile(re.escape(refused_name) + r"-[A-Za-z0-9]{10}")
    leaked = sorted(i for i in after - before if refused_id.fullmatch(i))
    assert leaked == [], f"the refused request left {len(leaked)} memory(ies) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
