"""ingest-data-into-memory-without-strategy-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-into-memory-without-strategy-rejected"
GROUP = "state"
SERVICES = ["bedrock-agentcore"]

_NO_STRATEGY = "Memory has no eligible strategy to ingest content into"
# The modelled MemoryId: a name-like prefix, a hyphen and ten alphanumerics.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")


def _refused(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _settled(control, memory_id: str, budget_s: float = 300.0) -> dict:
    """GetMemory once the memory and each of its strategies report ACTIVE."""
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        states = [memory["status"]] + [s.get("status", "ACTIVE") for s in memory.get("strategies", [])]
        if all(s == "ACTIVE" for s in states):
            return memory
        if "FAILED" in states or time.monotonic() > deadline:
            raise AssertionError(f"memory did not settle to ACTIVE: statuses {states!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _record_ids(data, memory_id: str, namespace: str) -> list:
    """memoryRecordId of every record under ``namespace``, across pages."""
    ids, token = [], None
    while True:
        args = {"memoryId": memory_id, "namespace": namespace}
        if token:
            args["nextToken"] = token
        page = data.list_memory_records(**args)
        ids += [r["memoryRecordId"] for r in page["memoryRecordSummaries"]]
        token = page.get("nextToken")
        if not token:
            return ids


def _remove_memory(control, memory_id: str) -> None:
    """DeleteMemory, then wait for GetMemory to answer ResourceNotFoundException."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline, pause = time.monotonic() + 300, 2.0
    while time.monotonic() < deadline:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("memory was still readable 300s after DeleteMemory")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData into a memory with no strategy is refused with ValidationException; once a semantic
    strategy is added the identical request is accepted and its content is extracted into records.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=ctx.unique_name("sim2realBareMemory").replace("-", "_")[:48],
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), (
        f"memory id of {len(memory_id)} characters does not have the MemoryId shape"
    )
    bare = _settled(control, memory_id)
    assert bare.get("strategies", []) == [], f"new memory already has strategies {bare['strategies']!r}"

    actor = "reader_" + ctx.unique_name("x").replace("-", "")
    namespace = f"/library/{actor}/"
    request = {
        "memoryId": memory_id,
        "source": {"inline": {"payload": [
            {"conversational": {"content": {"text": f"I am {actor} and my library card number is 4417."},
                                "role": "USER"}},
            {"conversational": {"content": {"text": "Noted: your library card number is 4417."},
                                "role": "ASSISTANT"}},
        ]}},
        "contentTimestamp": datetime.now(timezone.utc),
        "actorId": actor,
    }

    got = _refused(lambda: data.ingest_data(**request))
    assert got == ("ValidationException", _NO_STRATEGY), f"IngestData with no strategy answered {got!r}"

    control.update_memory(
        memoryId=memory_id,
        memoryStrategies={"addMemoryStrategies": [
            {"semanticMemoryStrategy": {"name": "library", "namespaceTemplates": ["/library/{actorId}/"]}}
        ]},
    )
    after = _settled(control, memory_id)
    assert len(after.get("strategies", [])) == 1, f"memory strategies after update: {after.get('strategies')!r}"

    # The identical request, now that an eligible strategy exists.
    accepted = data.ingest_data(**request)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"IngestData after adding a strategy answered HTTP {accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    deadline, pause = time.monotonic() + 600, 2.0
    ids: list = []
    while time.monotonic() < deadline:
        ids = _record_ids(data, memory_id, namespace)
        if ids:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert ids, f"no memory record was extracted under {namespace!r} after the accepted IngestData"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
