"""update-memory-add-summary-strategy-without-session-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-memory-add-summary-strategy-without-session-rejected"
GROUP = "strategy-validation"
SERVICES = ["bedrock-agentcore-control"]

_RECAP = "runningRecap"
_PER_SESSION = "/recaps/{actorId}/{sessionId}/"
_PER_ACTOR = "/recaps/{actorId}/"
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")


def _memory_name(ctx) -> str:
    """Memory names allow letters, digits and underscores only."""
    raw = ctx.unique_name("sim2realRecapAdd")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:48]


def _adding(template: str) -> dict:
    return {
        "addMemoryStrategies": [
            {"summaryMemoryStrategy": {"name": _RECAP, "namespaceTemplates": [template]}}
        ]
    }


def _settled(control, memory_id: str) -> dict:
    """Poll GetMemory until the memory leaves CREATING and UPDATING; raise after 300 s."""
    deadline = time.monotonic() + 300.0
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] not in ("CREATING", "UPDATING"):
            return memory
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {memory['status']!r} after 300 s")
        time.sleep(2.0)


def _remove_memory(control, memory_id: str) -> None:
    """Delete once the memory is settled; return when it reads DELETING or not-found."""
    deadline = time.monotonic() + 50.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
            if status == "DELETING":
                return
            if status not in ("CREATING", "UPDATING"):
                control.delete_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory delete not accepted within 50 s; status {status!r}")
        time.sleep(2.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding a summary strategy to an existing memory is refused when its namespace template lacks
    {sessionId} and leaves the memory without it; the same strategy scoped per session is added.
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=7, tags={"sim2real": CHECK}
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.fullmatch(memory_id), f"memory id of {len(memory_id)} chars breaks its pattern"

    memory = _settled(control, memory_id)
    assert memory["status"] == "ACTIVE", (
        f"the strategy-free memory ended {memory['status']!r}: {memory.get('failureReason')!r}"
    )
    assert memory.get("strategies", []) == [], (
        f"a memory created without strategies reports {len(memory['strategies'])} of them"
    )

    code, message = _refusal(
        lambda: control.update_memory(memoryId=memory_id, memoryStrategies=_adding(_PER_ACTOR))
    )
    expected = (
        "ValidationException",
        f"Validation failed during UpdateMemory: Memory strategy {_RECAP} is of Summarization "
        "type requiring {sessionId} as a mandatory part of namespace",
    )
    assert (code, message) == expected, (
        f"adding a summary strategy without {{sessionId}} answered {(code, message)!r}"
    )

    unchanged = _settled(control, memory_id)
    assert unchanged["status"] == "ACTIVE", f"the refused update left status {unchanged['status']!r}"
    assert unchanged.get("strategies", []) == [], (
        f"the refused update still attached {len(unchanged['strategies'])} strategy(ies)"
    )

    control.update_memory(memoryId=memory_id, memoryStrategies=_adding(_PER_SESSION))
    after = _settled(control, memory_id)
    assert after["status"] == "ACTIVE", (
        f"the memory ended {after['status']!r} after the accepted update: "
        f"{after.get('failureReason')!r}"
    )
    found = [(s["name"], s["type"], s["namespaceTemplates"]) for s in after["strategies"]]
    assert found == [(_RECAP, "SUMMARIZATION", [_PER_SESSION])], (
        f"after adding the session-scoped summary strategy the memory reports {found!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
