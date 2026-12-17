"""memory-stringlist-max-items-five-keeps-five-labels-six-refused."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-stringlist-max-items-five-keeps-five-labels-six-refused"
GROUP = "metadata-schema"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control"]

_NS = "/tickets/labels/"
_LABELS = ["billing", "urgent", "mobile", "refund", "repeat"]


def _strategies(max_items: int) -> list[dict]:
    """One semantic strategy whose single STRINGLIST key caps its list at ``max_items``."""
    entry = {
        "key": "labels",
        "type": "STRINGLIST",
        "extractionConfig": {
            "llmExtractionConfig": {
                "definition": "Short labels that classify the support ticket.",
                "validation": {"stringListValidation": {"maxItems": max_items}},
            }
        },
    }
    return [
        {
            "semanticMemoryStrategy": {
                "name": "ticketLabels",
                "namespaceTemplates": [_NS],
                "memoryRecordSchema": {"metadataSchema": [entry]},
            }
        }
    ]


def _wait_gone(control, memory_id: str) -> None:
    """DeleteMemory, then poll GetMemory until ResourceNotFoundException."""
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
    raise AssertionError("DeleteMemory did not remove the memory within 300 s")


def _wait_active(control, memory_id: str, within_s: float = 480.0) -> dict:
    give_up = time.monotonic() + within_s
    while True:
        got = control.get_memory(memoryId=memory_id)["memory"]
        if got["status"] == "ACTIVE":
            return got
        assert got["status"] != "FAILED", "the memory settled on 'FAILED'"
        if time.monotonic() > give_up:
            raise AssertionError(f"the memory stayed {got['status']!r} instead of becoming 'ACTIVE'")
        time.sleep(2)


def _create_refused(ctx, control, request: dict) -> tuple[str, str]:
    """The (code, message) refusing ``request``; if a memory is made, it is cleaned up and the check fails."""
    try:
        made = control.create_memory(**request)["memory"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda mid=made["id"]: _wait_gone(control, mid))
    raise AssertionError("CreateMemory accepted a list cap above 5")


def _listed(control) -> set[str]:
    seen: set[str] = set()
    req: dict = {"maxResults": 100}
    for _ in range(30):
        page = control.list_memories(**req)
        seen.update(m["id"] for m in page["memories"])
        if not page.get("nextToken"):
            break
        req["nextToken"] = page["nextToken"]
    return seen


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A STRINGLIST schema entry accepts maxItems 5, and a record under that strategy keeps a five-item
    list; maxItems 6 is refused and creates no memory.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    good = ctx.unique_name("sim2real_cap5_").replace("-", "_")
    memory_id = control.create_memory(
        name=good,
        description="sim2real- list cap at five",
        eventExpiryDuration=7,
        memoryStrategies=_strategies(5),
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _wait_gone(control, mid))
    assert re.fullmatch(re.escape(good) + r"-[A-Za-z0-9]{10}", memory_id), (
        f"CreateMemory returned an id of {len(memory_id)} chars, not '<name>-<10 alphanumerics>'"
    )
    memory = _wait_active(control, memory_id)

    (strategy,) = memory["strategies"]
    (entry,) = strategy["memoryRecordSchema"]["metadataSchema"]
    cap = entry["extractionConfig"]["llmExtractionConfig"]["validation"]["stringListValidation"]["maxItems"]
    assert (entry["key"], cap) == ("labels", 5), f"GetMemory reports key {entry['key']!r} with maxItems {cap!r}"

    written = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[
            {
                "requestIdentifier": "ticket-a",
                "namespaces": [_NS],
                "content": {"text": "Customer asked twice for a refund of a duplicate mobile charge."},
                "timestamp": dt.datetime.now(dt.timezone.utc),
                "memoryStrategyId": strategy["strategyId"],
                "metadata": {"labels": {"stringListValue": list(_LABELS)}},
            }
        ],
    )
    assert written["failedRecords"] == [], f"the five-label record failed: {written['failedRecords']!r}"
    (ok,) = written["successfulRecords"]

    record = data.get_memory_record(memoryId=memory_id, memoryRecordId=ok["memoryRecordId"])["memoryRecord"]
    labels = record["metadata"]["labels"]["stringListValue"]
    assert labels == _LABELS, f"the stored record carries labels {labels!r}"

    bad = ctx.unique_name("sim2real_cap6_").replace("-", "_")
    baseline = _listed(control)
    assert memory_id in baseline, "ListMemories omits the memory with maxItems 5"
    answer = _create_refused(
        ctx,
        control,
        {
            "name": bad,
            "description": "sim2real- list cap at six",
            "eventExpiryDuration": 7,
            "memoryStrategies": _strategies(6),
            "tags": {"sim2real": CHECK},
        },
    )
    field = (
        "memoryStrategies.1.member.semanticMemoryStrategy.memoryRecordSchema.metadataSchema.1.member"
        ".extractionConfig.llmExtractionConfig.validation.stringListValidation.maxItems"
    )
    message = f"1 validation error detected: Value at '{field}' failed to satisfy constraint: " + (
        "Member must have value less than or equal to 5"
    )
    assert answer == ("ValidationException", message), f"maxItems 6 answered {answer!r}"

    present = _listed(control)
    assert memory_id in present, "ListMemories stopped listing the memory with maxItems 5"
    shaped = re.compile(re.escape(bad) + r"-[A-Za-z0-9]{10}")
    appeared = [i for i in present - baseline if shaped.fullmatch(i)]
    assert appeared == [], f"{len(appeared)} memory(ies) appeared for the refused maxItems 6"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
