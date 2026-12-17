"""ingest-data-combined-payload-over-limit-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-combined-payload-over-limit-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

# Combined-size ceiling of one IngestData request, and what each payload item adds to its text.
_CEILING_BYTES = 102400
_ITEM_OVERHEAD_BYTES = 4


def _memory_name(ctx) -> str:
    raw = ctx.unique_name("simrealIngestCap")
    return "".join(c for c in raw if c.isalnum())[:48]


def _await_active(control, memory_id: str, budget_s: float = 300.0) -> None:
    """Poll GetMemory until the memory is ACTIVE; raise on FAILED or when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED":
            raise AssertionError("memory reached FAILED instead of ACTIVE")
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_memory(control, memory_id: str) -> None:
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _counted(lengths) -> int:
    return sum(lengths) + _ITEM_OVERHEAD_BYTES * len(lengths)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData refuses a request whose payload items together reach 102400 bytes, though each
    item alone is accepted, while one byte less in total is accepted: the cap is on the sum.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=_memory_name(ctx),
        eventExpiryDuration=7,
        memoryStrategies=[{"semanticMemoryStrategy": {
            "name": "facts", "namespaceTemplates": ["/facts/{actorId}"]}}],
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _delete_memory(control, mid))
    _await_active(control, memory_id)

    actor = "ingest-cap-actor"

    def ingest(session: str, lengths):
        return data.ingest_data(
            memoryId=memory_id,
            source={"inline": {"payload": [
                {"conversational": {"content": {"text": "m" * n}, "role": "USER"}}
                for n in lengths
            ]}},
            contentTimestamp=datetime.now(timezone.utc),
            actorId=actor,
            sessionId=session,
        )

    half = (_CEILING_BYTES - 2 * _ITEM_OVERHEAD_BYTES) // 2
    under = (half, half - 1)
    at_ceiling = (half, half)
    assert _counted(under) == _CEILING_BYTES - 1 and _counted(at_ceiling) == _CEILING_BYTES, (
        f"payload lengths {under!r} and {at_ceiling!r} do not straddle the ceiling"
    )

    accepted = ingest("cap-under", under)
    assert accepted["sessionId"] == "cap-under", (
        f"a request one byte under the ceiling returned sessionId {accepted.get('sessionId')!r}"
    )

    got = _refusal(lambda: ingest("cap-at", at_ceiling))
    want = (
        "ValidationException",
        f"Payload size of {_CEILING_BYTES} bytes exceeds the maximum allowed size of "
        f"{_CEILING_BYTES} bytes",
    )
    assert got == want, f"a request counted at {_CEILING_BYTES} bytes answered {got!r}, expected {want!r}"

    over = (half, half + 1)
    got_over = _refusal(lambda: ingest("cap-over", over))
    want_over = (
        "ValidationException",
        f"Payload size of {_counted(over)} bytes exceeds the maximum allowed size of "
        f"{_CEILING_BYTES} bytes",
    )
    assert got_over == want_over, f"a larger request answered {got_over!r}, expected {want_over!r}"

    for i, n in enumerate(at_ceiling):
        alone = ingest(f"cap-part-{i}", (n,))
        assert alone["sessionId"] == f"cap-part-{i}", (
            f"item {i} of the refused request, sent alone, returned {alone.get('sessionId')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
