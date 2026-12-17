"""ingest-data-over-one-hundred-payload-items-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-over-one-hundred-payload-items-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_ITEM_LIMIT = 100
_NAMESPACE = "/facts/{actorId}/"
# The modelled MemoryId: a name-like prefix, a hyphen and ten alphanumerics.
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
# The modelled SessionId: 1 to 100 characters, starting with a letter or digit.
_SESSION_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}")


def _items(marker: str, count: int) -> list:
    """``count`` short conversational items that all mention ``marker``."""
    return [
        {
            "conversational": {
                "content": {"text": f"Shelf {i} in the {marker} archive holds a box of brass keys."},
                "role": "USER",
            }
        }
        for i in range(count)
    ]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _records(data, memory_id: str, namespace: str) -> list:
    """Every memory record summary under ``namespace``, following nextToken."""
    out, token = [], None
    while True:
        kwargs = {"memoryId": memory_id, "namespace": namespace}
        if token:
            kwargs["nextToken"] = token
        page = data.list_memory_records(**kwargs)
        out.extend(page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return out


def _delete_memory(control, memory_id: str, budget_s: float = 300.0) -> None:
    """Delete the memory and wait until GetMemory answers ResourceNotFoundException."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline, delay = time.monotonic() + budget_s, 2.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present in status {status!r} after {budget_s}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData accepts exactly 100 payload items and extracts records from them, but refuses 101
    with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    # The SDK enforces the modelled list bound itself; the service must be the one that refuses.
    data = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    name = ctx.unique_name("sim2realIngestCap").replace("-", "_")[:48]
    created = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        memoryStrategies=[{"semanticMemoryStrategy": {"name": "facts", "namespaceTemplates": [_NAMESPACE]}}],
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _delete_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), (
        f"memory id of {len(memory_id)} characters does not have the MemoryId shape"
    )

    deadline, delay = time.monotonic() + 300, 2.0
    status = None
    while time.monotonic() < deadline:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status in ("ACTIVE", "FAILED"):
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    assert status == "ACTIVE", f"memory never became ACTIVE; last status {status!r}"

    marker = ctx.unique_name("quillon").replace("-", "")
    refused_actor = "refused_" + marker
    accepted_actor = "accepted_" + marker

    # One past the documented maximum.
    code, message = _refusal(lambda: data.ingest_data(
        memoryId=memory_id,
        source={"inline": {"payload": _items(marker, _ITEM_LIMIT + 1)}},
        contentTimestamp=datetime.now(timezone.utc),
        actorId=refused_actor,
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'source.inline.payload' failed to satisfy "
        "constraint: Member must have length less than or equal to 100",
    ), f"101 payload items answered {code!r}: {message!r}"

    # Legal neighbour: exactly the maximum is accepted on the same memory.
    accepted = data.ingest_data(
        memoryId=memory_id,
        source={"inline": {"payload": _items(marker, _ITEM_LIMIT)}},
        contentTimestamp=datetime.now(timezone.utc),
        actorId=accepted_actor,
    )
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"100 payload items answered HTTP {accepted['ResponseMetadata']['HTTPStatusCode']!r}, expected 202"
    )
    session_id = accepted.get("sessionId") or ""
    assert _SESSION_ID.fullmatch(session_id), (
        f"accepted IngestData sessionId of {len(session_id)} characters does not have the SessionId shape"
    )

    # Extraction is asynchronous: wait for the accepted content to surface as records.
    accepted_ns = _NAMESPACE.format(actorId=accepted_actor)
    deadline, delay = time.monotonic() + 600, 2.0
    found: list = []
    while time.monotonic() < deadline:
        found = _records(data, memory_id, accepted_ns)
        if found:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    assert found, f"no memory record appeared under {accepted_ns!r} from the 100 accepted items"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
