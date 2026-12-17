"""ingest-data-payload-item-of-100-kib-rejected."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-payload-item-of-100-kib-rejected"
GROUP = "memory-ingest"
SERVICES = ["bedrock-agentcore"]

#: The 100 KB bound on one payload item: an item must be smaller than this many bytes.
_ITEM_BYTES = 102_400
#: Every UTF-8 encoding of this character is two bytes, so a text of it is half as long in
#: characters as in bytes and stays far inside the model's 100,000-character bound.
_WIDE = "\u00e9"
_ROLE = "USER"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _memory_gone(control, memory_id: str, budget_s: float) -> bool:
    """Poll the memory until a read no longer finds it; False if it is still there at the end."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        if time.monotonic() > deadline:
            return False
        time.sleep(2)


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory unless it is already going; it holds no key or role, so none waits on it."""
    try:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "DELETING":
        control.delete_memory(memoryId=memory_id)
    try:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "DELETING":
        raise AssertionError(f"memory is {status!r} after its delete, expected 'DELETING'")


def _active_memory(ctx, control) -> str:
    """A memory with one built-in strategy of this check's own, ACTIVE; deleted at cleanup."""
    name = "sim2real_ingest_" + uuid.uuid4().hex[:12]
    memory = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK},
        description="sim2real ingest item size",
        memoryStrategies=[{"semanticMemoryStrategy": {
            "name": "facts", "namespaceTemplates": ["/facts/{actorId}"]}}])["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(_teardown(lambda: _remove_memory(control, memory_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    status = memory["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert status == "ACTIVE", f"the memory settled in {status!r}, expected 'ACTIVE'"
    return memory_id


def _ingest(data, memory_id: str, actor: str, session: str, text: str):
    return data.ingest_data(
        memoryId=memory_id, actorId=actor, sessionId=session,
        contentTimestamp=datetime.now(timezone.utc),
        source={"inline": {"payload": [{"conversational": {"content": {"text": text}, "role": _ROLE}}]}})


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the ingest to be refused, it was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """IngestData measures a payload item in UTF-8 bytes of its text and role and refuses one of
    100 KB (102,400 bytes) while accepting one byte less, both far under 100,000 characters.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)
    actor = "sim2real-actor-" + uuid.uuid4().hex[:8]
    under, at_limit = "under" + uuid.uuid4().hex[:12], "edge" + uuid.uuid4().hex[:12]

    wide = _WIDE * ((_ITEM_BYTES - len(_ROLE)) // 2)
    item_bytes = len(wide.encode("utf-8")) + len(_ROLE)
    assert item_bytes == _ITEM_BYTES, f"the at-limit item is {item_bytes} bytes"
    largest = wide[:-1] + "a"
    accepted = _ingest(data, memory_id, actor, under, largest)
    assert accepted["sessionId"] == under, (
        f"an item of {_ITEM_BYTES - 1} bytes answered sessionId {accepted.get('sessionId')!r}, "
        f"expected the session it was sent with")

    code, message = _refusal(lambda: _ingest(data, memory_id, actor, at_limit, wide))
    limit_tail = f" exceeds the maximum allowed size of {_ITEM_BYTES} bytes"
    assert code == "ValidationException" and message.startswith("Payload size of ") and (
        message.endswith(limit_tail)), (
        f"an item of {_ITEM_BYTES} bytes answered {code!r} {message!r}, expected ValidationException "
        f"naming the {_ITEM_BYTES}-byte maximum")

    control.delete_memory(memoryId=memory_id)
    assert _memory_gone(control, memory_id, 240), "the memory was still readable 240 s after its delete"
    code, message = _refusal(lambda: _ingest(data, memory_id, actor, under, largest))
    assert code == "ResourceNotFoundException" and message.startswith("Memory not found: ") and (
        message.endswith(memory_id)), (
        f"an ingest into the deleted memory answered {code!r} {message!r}, expected "
        "ResourceNotFoundException naming the memory id")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
