"""create-memory-client-token-replay-returns-same-memory."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-memory-client-token-replay-returns-same-memory'
GROUP = 'memories'
SERVICES = ['opensearchmemory']

_SPACE_WAIT_S = 900
_INDEX_WAIT_S = 300
_STRATEGY = "traveller-facts"


def _limit(ctx, want: float) -> float:
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - 30.0))


def _code_and_text(fn) -> tuple[str, str]:
    """What ``fn`` is refused with, as ``(code, message)``; it succeeding raises."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected, got a success: {value!r}")


def _await_active(ctx, osm, space_id: str) -> None:
    deadline = time.monotonic() + _limit(ctx, _SPACE_WAIT_S)
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"space stopped short of ACTIVE at {status!r}")
        time.sleep(2)


def _space_teardown(ctx, osm, space_id: str):
    """Delete the space once nothing is pending on it, and wait until it is not found."""

    def undo() -> None:
        deadline = time.monotonic() + _limit(ctx, 600)
        try:
            while osm.get_space(spaceId=space_id)["status"] in ("CREATING", "UPDATING"):
                if time.monotonic() > deadline:
                    raise AssertionError("space kept a pending change; delete not sent")
                time.sleep(2)
            osm.delete_space(spaceId=space_id)
            while True:
                osm.get_space(spaceId=space_id)
                if time.monotonic() > deadline:
                    raise AssertionError("space outlived its delete")
                time.sleep(2)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _indexed(ctx, osm, space_id: str, memory_id: str) -> dict:
    """GetMemory once the memory is indexed; until then the service answers not found."""
    deadline = time.monotonic() + _limit(ctx, _INDEX_WAIT_S)
    while True:
        try:
            return osm.get_memory(spaceId=space_id, memoryId=memory_id)["memory"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory {memory_id!r} never became readable")
        time.sleep(2)


def _actor_memories(osm, space_id: str, actor: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"spaceId": space_id, "actorIds": [actor]}
    while True:
        page = osm.list_memories(**kwargs)
        ids += [m["memoryId"] for m in page["memories"]]
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _listed(ctx, osm, space_id: str, actor: str, want: set[str]) -> list[str]:
    """ListMemories for the actor, polled until every id in ``want`` is listed."""
    deadline = time.monotonic() + _limit(ctx, 180)
    while True:
        ids = _actor_memories(osm, space_id, actor)
        if want <= set(ids) or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateMemory replayed with its client token returns the same memoryId and stores one memory;
    the token reused with other content is a ConflictException, and a new token stores another.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/MemoryAPIReference/API_CreateMemory.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-mem-"),
        memoryStrategies=[{"type": "SEMANTIC", "name": _STRATEGY}],
        tags=[{"key": "sim2real", "value": CHECK}],
        clientToken=str(uuid.uuid4()),
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(_space_teardown(ctx, osm, space_id))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), f"spaceId shape {space_id!r}"
    _await_active(ctx, osm, space_id)

    actor = f"actor-{uuid.uuid4().hex[:12]}"
    session = f"session-{uuid.uuid4().hex[:12]}"
    token = str(uuid.uuid4())
    original = "The traveller prefers aisle seats on long flights."

    def write(content: str, tok: str) -> dict:
        return osm.create_memory(
            spaceId=space_id, name=_STRATEGY, content=content,
            actorId=actor, sessionId=session, clientToken=tok,
        )["memory"]

    first = write(original, token)
    memory_id = first["memoryId"]
    assert isinstance(memory_id, str) and 0 < len(memory_id) <= 512, f"memoryId shape {memory_id!r}"
    assert (first["name"], first["actorId"], first["sessionId"]) == (_STRATEGY, actor, session), (
        f"memory filed as {first['name']!r}/{first['actorId']!r}/{first['sessionId']!r}"
    )

    replay = write(original, token)
    assert replay["memoryId"] == memory_id, f"the replay minted memory {replay['memoryId']!r}"

    got = _code_and_text(lambda: write("The traveller keeps a vegetarian diet.", token))
    assert got == (
        "ConflictException",
        "clientToken reused with different request content",
    ), f"token reused with other content: {got!r}"

    body = _indexed(ctx, osm, space_id, memory_id)
    assert body["content"] == original, f"stored content is {body['content']!r}"
    assert body["strategyName"] == _STRATEGY, f"stored under strategy {body.get('strategyName')!r}"
    assert body["memoryType"] == "SEMANTIC", f"memory type {body['memoryType']!r}"

    other = write("The traveller keeps a vegetarian diet.", str(uuid.uuid4()))
    assert other["memoryId"] != memory_id, "a new token returned the first memory"
    _indexed(ctx, osm, space_id, other["memoryId"])
    ids = _listed(ctx, osm, space_id, actor, {memory_id, other["memoryId"]})
    assert sorted(ids) == sorted([memory_id, other["memoryId"]]), (
        f"the actor holds {len(ids)} memories, expected the two written: {ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
