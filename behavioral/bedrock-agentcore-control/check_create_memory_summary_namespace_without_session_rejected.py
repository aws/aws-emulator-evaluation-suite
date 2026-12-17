"""create-memory-summary-namespace-without-session-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-memory-summary-namespace-without-session-rejected"
GROUP = "strategy-validation"
SERVICES = ["bedrock-agentcore-control"]

_SCOPED = "/digest/{actorId}/{sessionId}/"
_ACTOR_ONLY = "/digest/{actorId}/"
_STRATEGY = "sessionDigest"


def _memory_name(ctx, prefix: str) -> str:
    """Memory names allow letters, digits and underscores only."""
    raw = ctx.unique_name(prefix)
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:48]


def _summary_strategy(template: str) -> list[dict]:
    return [{"summaryMemoryStrategy": {"name": _STRATEGY, "namespaceTemplates": [template]}}]


def _create_refused(ctx, control, name: str, template: str) -> tuple[str, str]:
    """(code, message) of a CreateMemory refusal; an accepted create is cleaned up and fails."""
    try:
        got = control.create_memory(
            name=name,
            eventExpiryDuration=7,
            memoryStrategies=_summary_strategy(template),
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    ctx.on_cleanup(lambda mid=got["memory"]["id"]: _remove_memory(control, mid))
    raise AssertionError(f"expected a refusal, but CreateMemory accepted {template!r}")


def _settle(control, memory_id: str) -> dict:
    """Poll GetMemory until the memory leaves CREATING; raise after 300 s."""
    deadline = time.monotonic() + 300.0
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] != "CREATING":
            return memory
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still CREATING after 300 s: {memory['status']!r}")
        time.sleep(2.0)


def _remove_memory(control, memory_id: str) -> None:
    """Delete once the memory is out of CREATING; return when it reads DELETING or not-found."""
    deadline = time.monotonic() + 50.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
            if status == "DELETING":
                return
            if status != "CREATING":
                control.delete_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory delete not accepted within 50 s; status {status!r}")
        time.sleep(2.0)


def _id_of(name: str) -> re.Pattern:
    """A memory id is its name, a hyphen and ten letters or digits."""
    return re.compile(re.escape(name) + r"-[a-zA-Z0-9]{10}")


def _listed_ids(control) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = control.list_memories(**kwargs)
        names.update(m["id"] for m in page["memories"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A summary strategy's namespace template must carry {sessionId}: one scoped by {actorId} and
    {sessionId} is accepted and kept verbatim, while one with {actorId} alone is refused.
    """
    control = ctx.client("bedrock-agentcore-control")

    scoped_name = _memory_name(ctx, "sim2realDigestOk")
    created = control.create_memory(
        name=scoped_name,
        eventExpiryDuration=7,
        memoryStrategies=_summary_strategy(_SCOPED),
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _id_of(scoped_name).fullmatch(memory_id), (
        f"the memory id of {len(memory_id)} chars is not its {len(scoped_name)}-char name, "
        "a hyphen and a ten-character suffix"
    )

    memory = _settle(control, memory_id)
    assert memory["status"] == "ACTIVE", (
        f"the memory with a session-scoped summary namespace ended {memory['status']!r}: "
        f"{memory.get('failureReason')!r}"
    )
    strategies = memory["strategies"]
    assert len(strategies) == 1, f"expected one strategy, got {len(strategies)}"
    strategy = strategies[0]
    assert strategy["type"] == "SUMMARIZATION", f"strategy type is {strategy['type']!r}"
    assert strategy["namespaceTemplates"] == [_SCOPED], (
        f"the stored template is {strategy['namespaceTemplates']!r}, expected [{_SCOPED!r}] "
        "with its placeholders unresolved"
    )

    refused_name = _memory_name(ctx, "sim2realDigestBad")
    code, message = _create_refused(ctx, control, refused_name, _ACTOR_ONLY)
    expected = (
        "ValidationException",
        f"Validation failed during CreateMemory: Memory strategy {_STRATEGY} is of Summarization "
        "type requiring {sessionId} as a mandatory part of namespace",
    )
    assert (code, message) == expected, (
        f"a summary namespace without {{sessionId}} answered {(code, message)!r}"
    )

    listed = _listed_ids(control)
    refused_id = _id_of(refused_name)
    leaked = sorted(i for i in listed if refused_id.fullmatch(i))
    assert leaked == [], f"the refused create left {len(leaked)} memory listed under its name"
    assert memory_id in listed, "the accepted memory is missing from ListMemories"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
