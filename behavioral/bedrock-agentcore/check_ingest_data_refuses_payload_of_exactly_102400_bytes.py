"""ingest-data-refuses-payload-of-exactly-102400-bytes."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-refuses-payload-of-exactly-102400-bytes"
GROUP = "memory-ingest"
SERVICES = ["bedrock-agentcore"]

_REQUEST_BYTES = 102_400
_ROLE = "USER"
_SENTENCE = "The warehouse inventory count for aisle seven stayed level this week. "


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _memory_status(ctl, memory_id: str) -> str | None:
    """The memory's status, or None once it no longer exists."""
    try:
        return ctl.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_memory(ctl, memory_id: str, budget_s: float = 240.0) -> None:
    """Delete the memory once it is out of CREATING, then wait until it reads as gone."""
    deadline = time.monotonic() + budget_s
    while _memory_status(ctl, memory_id) == "CREATING":
        if time.monotonic() > deadline:
            raise AssertionError("memory still CREATING when its teardown ran out of time")
        time.sleep(2)
    try:
        ctl.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while _memory_status(ctl, memory_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError("memory still readable after DeleteMemory and the teardown budget")
        time.sleep(2)


def _payload(total: int) -> list[dict]:
    """Two conversational items whose text and role bytes add up to exactly ``total``."""
    texts = total - 2 * len(_ROLE)
    sizes = (texts // 2, texts - texts // 2)
    items = []
    for size in sizes:
        text = (_SENTENCE * (size // len(_SENTENCE) + 1))[:size]
        items.append({"conversational": {"content": {"text": text}, "role": _ROLE}})
    return items


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """IngestData accepts items whose text and role bytes total 102,399 and refuses exactly 102,400,
    the size it names as its maximum, though each item is far under its own bound.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-ingest-data.html
    """
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real_ingmax_").replace("-", "_")[:48]
    memory_id = ctl.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK},
        description="sim2real memory for an ingest size bound",
        memoryStrategies=[{"semanticMemoryStrategy": {
            "name": "sim2real_facts", "namespaceTemplates": ["/facts/{actorId}"],
        }}],
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(ctl, mid))

    deadline = time.monotonic() + 300
    while (status := _memory_status(ctl, memory_id)) == "CREATING":
        assert time.monotonic() < deadline, "memory stayed CREATING for 300s"
        time.sleep(2)
    assert status == "ACTIVE", f"memory settled in {status!r}, expected 'ACTIVE'"

    actor = ctx.unique_name("sim2real-actor-")
    at_limit, over_limit = _payload(_REQUEST_BYTES - 1), _payload(_REQUEST_BYTES)

    session = ctx.unique_name("sim2real-fits-")
    accepted = data.ingest_data(
        memoryId=memory_id, actorId=actor, sessionId=session,
        contentTimestamp=datetime.now(timezone.utc), source={"inline": {"payload": at_limit}},
    )
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"a 102,399-byte ingest answered HTTP {accepted['ResponseMetadata']['HTTPStatusCode']}, expected 202"
    )
    assert accepted["sessionId"] == session, (
        f"the accepted ingest reported session {accepted['sessionId']!r}, not the one it was sent"
    )

    code, message = _refusal(lambda: data.ingest_data(
        memoryId=memory_id, actorId=actor, sessionId=ctx.unique_name("sim2real-over-"),
        contentTimestamp=datetime.now(timezone.utc), source={"inline": {"payload": over_limit}},
    ))
    assert (code, message) == (
        "ValidationException",
        f"Payload size of {_REQUEST_BYTES} bytes exceeds the maximum allowed size of {_REQUEST_BYTES} bytes",
    ), f"a 102,400-byte ingest was answered {code!r} {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
