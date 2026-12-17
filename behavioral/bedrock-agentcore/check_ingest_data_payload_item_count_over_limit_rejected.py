"""ingest-data-payload-item-count-over-limit-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-payload-item-count-over-limit-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_MAX_ITEMS = 100


def _name_for(ctx) -> str:
    return "".join(c for c in ctx.unique_name("simrealIngestCount") if c.isalnum())[:48]


def _until_active(control, memory_id: str, budget_s: float = 300.0) -> None:
    """Poll GetMemory to ACTIVE; FAILED or an exhausted budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED":
            raise AssertionError("memory reached FAILED, not ACTIVE")
        if time.monotonic() > deadline:
            raise AssertionError(f"memory was still {status!r} after {budget_s}s")
        time.sleep(2)


def _remove_memory(control, memory_id: str) -> None:
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; if the call succeeds, raise with its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the request returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData accepts 100 payload items in one request and refuses 101 of the same items;
    the refused session id then accepts 100 items.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=_name_for(ctx),
        eventExpiryDuration=7,
        memoryStrategies=[{"summaryMemoryStrategy": {
            "name": "digest", "namespaceTemplates": ["/digest/{actorId}/{sessionId}"]}}],
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    _until_active(control, memory_id)

    def send(session: str, count: int):
        return data.ingest_data(
            memoryId=memory_id,
            source={"inline": {"payload": [
                {"conversational": {"content": {"text": f"line {i} of {count}"}, "role": "USER"}}
                for i in range(count)
            ]}},
            contentTimestamp=datetime.now(timezone.utc),
            actorId="item-count-actor",
            sessionId=session,
        )

    at_limit = send("count-at-limit", _MAX_ITEMS)
    assert at_limit["sessionId"] == "count-at-limit", (
        f"{_MAX_ITEMS} items returned sessionId {at_limit.get('sessionId')!r}"
    )

    got = _refused(lambda: send("count-over-limit", _MAX_ITEMS + 1))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'source.inline.payload' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_MAX_ITEMS}",
    )
    assert got == want, f"{_MAX_ITEMS + 1} items answered {got!r}, expected {want!r}"

    retried = send("count-over-limit", _MAX_ITEMS)
    assert retried["sessionId"] == "count-over-limit", (
        f"the refused session, resent with {_MAX_ITEMS} items, returned {retried.get('sessionId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
