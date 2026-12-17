"""list-memories-strategy-name-undeclared-or-over-255-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-memories-strategy-name-undeclared-or-over-255-rejected'
GROUP = 'memories'
SERVICES = ['opensearchmemory']

_UP_BUDGET_S = 900
_DECLARED = "n" * 64


def _bounded(ctx, want: float) -> float:
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - 30.0))


def _rejection(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _active(ctx, osm, space_id: str) -> None:
    deadline = time.monotonic() + _bounded(ctx, _UP_BUDGET_S)
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"space did not come up; status {status!r}")
        time.sleep(2)


def _retire(ctx, osm, space_id: str):
    """Teardown: delete the space after any pending change and wait until it is not found."""

    def undo() -> None:
        deadline = time.monotonic() + _bounded(ctx, 600)
        try:
            while osm.get_space(spaceId=space_id)["status"] in ("CREATING", "UPDATING"):
                if time.monotonic() > deadline:
                    raise AssertionError("space never settled for deletion")
                time.sleep(2)
            osm.delete_space(spaceId=space_id)
            while True:
                osm.get_space(spaceId=space_id)
                if time.monotonic() > deadline:
                    raise AssertionError("space did not finish deleting")
                time.sleep(2)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMemories lists a memory written under the space's declared strategy name, refuses a
    255-character name the space does not declare as an unknown strategy, and refuses a
    256-character name as over the member's length limit.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/MemoryAPIReference/API_ListMemories.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-sel-"),
        memoryStrategies=[{"type": "SEMANTIC", "name": _DECLARED}],
        tags=[{"key": "sim2real", "value": CHECK}],
        clientToken=str(uuid.uuid4()),
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(_retire(ctx, osm, space_id))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), f"spaceId shape {space_id!r}"
    _active(ctx, osm, space_id)

    def listing(name: str) -> dict:
        return osm.list_memories(
            spaceId=space_id,
            memoryStrategies=[{"memoryType": "SEMANTIC", "memoryStrategyNames": [name]}],
        )

    written = osm.create_memory(
        spaceId=space_id, name=_DECLARED, content="The guest prefers a quiet room.",
        actorId=f"actor-{uuid.uuid4().hex[:12]}", sessionId=f"session-{uuid.uuid4().hex[:12]}",
        clientToken=str(uuid.uuid4()),
    )["memory"]
    memory_id = written["memoryId"]
    assert isinstance(memory_id, str) and 0 < len(memory_id) <= 512, f"memoryId shape {memory_id!r}"

    deadline = time.monotonic() + _bounded(ctx, 180)
    listed = [m["memoryId"] for m in listing(_DECLARED)["memories"]]
    while memory_id not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = [m["memoryId"] for m in listing(_DECLARED)["memories"]]
    assert listed == [memory_id], f"the declared strategy lists {listed!r}, wrote {memory_id!r}"

    undeclared = "n" * 255
    got = _rejection(lambda: listing(undeclared))
    assert got == (
        "ValidationException",
        f"No strategy named '{undeclared}' of type SEMANTIC exists in this space.",
    ), f"a 255-character undeclared name: {got!r}"

    code, message = _rejection(lambda: listing("n" * 256))
    assert code == "ValidationException", f"a 256-character name: {code!r} {message!r}"
    assert message.startswith(
        "1 validation error detected: Value at 'memoryStrategies.1.member.memoryStrategyNames'"
        " failed to satisfy constraint: "
    ) and message.endswith("]"), f"a 256-character name: {message!r}"
    assert "length less than or equal to 255" in message, f"a 256-character name: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
