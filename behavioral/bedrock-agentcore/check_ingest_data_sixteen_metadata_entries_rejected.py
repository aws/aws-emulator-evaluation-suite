"""ingest-data-sixteen-metadata-entries-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-sixteen-metadata-entries-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_MAX_ENTRIES = 15
# The modelled MemoryId: a name-like prefix, a hyphen and ten alphanumerics.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")


def _metadata(count: int) -> dict:
    """``count`` distinct string metadata entries."""
    return {f"tag{i:02d}": {"stringValue": f"value-{i}"} for i in range(count)}


def _rejection(call) -> tuple:
    """(code, message) ``call`` is refused with; if it succeeds, raise naming the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, it answered {answer!r}")


def _summaries(data, memory_id: str, namespace: str) -> list:
    """Record summaries under ``namespace``, every page."""
    rows, cursor = [], None
    while True:
        req = {"memoryId": memory_id, "namespace": namespace}
        if cursor:
            req["nextToken"] = cursor
        page = data.list_memory_records(**req)
        rows += page["memoryRecordSummaries"]
        cursor = page.get("nextToken")
        if not cursor:
            return rows


def _discard_memory(control, memory_id: str) -> None:
    """DeleteMemory and wait until GetMemory reports it not found."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit, wait = time.monotonic() + 300, 2.0
    while time.monotonic() < limit:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)
    raise AssertionError("memory still readable 300s after DeleteMemory")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData takes at most 15 metadata entries: a request with 15 is accepted and extracted,
    while one with 16 is refused with ValidationException.
    """
    control = ctx.client("bedrock-agentcore-control")
    # The SDK enforces the modelled map bound itself; the service must be the one that refuses.
    data = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    made = control.create_memory(
        name=ctx.unique_name("sim2realMetaCap").replace("-", "_")[:48],
        eventExpiryDuration=7,
        memoryStrategies=[{"semanticMemoryStrategy": {"name": "prefs", "namespaceTemplates": ["/prefs/{actorId}/"]}}],
        tags={"sim2real": CHECK},
    )
    memory_id = made["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _discard_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), (
        f"memory id of {len(memory_id)} characters does not have the MemoryId shape"
    )

    limit, wait, status = time.monotonic() + 300, 2.0, None
    while time.monotonic() < limit:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status in ("ACTIVE", "FAILED"):
            break
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)
    assert status == "ACTIVE", f"memory status {status!r}, expected ACTIVE"

    tag = ctx.unique_name("p").replace("-", "")
    payload = [{"conversational": {"content": {"text": f"My favourite tea is smoky lapsang, says {tag}."},
                                   "role": "USER"}}]
    sixteen_actor, fifteen_actor = "sixteen_" + tag, "fifteen_" + tag

    got = _rejection(lambda: data.ingest_data(
        memoryId=memory_id, source={"inline": {"payload": payload}},
        contentTimestamp=datetime.now(timezone.utc), actorId=sixteen_actor,
        metadata=_metadata(_MAX_ENTRIES + 1),
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'metadata' failed to satisfy constraint: "
        "Member must have length less than or equal to 15",
    ), f"16 metadata entries answered {got!r}"

    ok = data.ingest_data(
        memoryId=memory_id, source={"inline": {"payload": payload}},
        contentTimestamp=datetime.now(timezone.utc), actorId=fifteen_actor,
        metadata=_metadata(_MAX_ENTRIES),
    )
    assert ok["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"15 metadata entries answered HTTP {ok['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    fifteen_ns = f"/prefs/{fifteen_actor}/"
    limit, wait, rows = time.monotonic() + 600, 2.0, []
    while time.monotonic() < limit:
        rows = _summaries(data, memory_id, fifteen_ns)
        if rows:
            break
        time.sleep(wait)
        wait = min(wait * 1.5, 15.0)
    assert rows, f"no record was extracted under {fifteen_ns!r} from the 15-entry request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
