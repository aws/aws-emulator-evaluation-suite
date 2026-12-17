"""direct-memory-takes-strategy-type-and-generated-session-until-deleted."""
from __future__ import annotations

import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-memory-takes-strategy-type-and-generated-session-until-deleted"
GROUP = "memories"
SERVICES = ["opensearchmemory"]

_STRATEGY = "guest-facts"
_SEAT = "The guest asks for a quiet room away from the elevator."
_MEAL = "The guest orders a vegetarian breakfast every morning."
_SESSION_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]*")


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too, naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(ctx, what: str, read, floor_s: float = 60.0):
    """Poll ``read`` until it returns something other than None, bounded by the time left."""
    deadline = time.monotonic() + max(floor_s, _left(ctx, 300.0) - 90)
    pause = 0.5
    while True:
        value = read()
        if value is not None:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _space_status(osm, space_id: str):
    """The space's status, or None while GetSpace does not find it yet."""
    try:
        return osm.get_space(spaceId=space_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_space(ctx, osm, space_id: str) -> None:
    """Delete the space once it can be deleted, and wait until GetSpace no longer finds it."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 30.0)
    while True:
        try:
            osm.delete_space(spaceId=space_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    _wait_for(
        ctx,
        f"space {space_id} to be deleted",
        lambda: True if _space_status(osm, space_id) is None else None,
        floor_s=45.0,
    )


def _settled(osm, space_id: str):
    """The space's status once it is no longer being created, else None."""
    status = _space_status(osm, space_id)
    return None if status in (None, "CREATING") else status


def _memory(osm, space_id: str, memory_id: str):
    """GetMemory's memory, or None while the memory is not indexed yet."""
    try:
        return osm.get_memory(spaceId=space_id, memoryId=memory_id)["memory"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _listed(osm, space_id: str, **filters) -> dict:
    """Every memory ListMemories returns for ``filters``, by id, across pages."""
    found, token = {}, None
    while True:
        kwargs = dict(spaceId=space_id, maxResults=100, **filters)
        if token:
            kwargs["nextToken"] = token
        page = osm.list_memories(**kwargs)
        for item in page["memories"]:
            found[item["memoryId"]] = item
        token = page.get("nextToken")
        if not token:
            return found


def _listing_when(osm, space_id: str, holds, **filters):
    """The listing for ``filters`` once ``holds`` accepts its set of ids, else None."""
    found = _listed(osm, space_id, **filters)
    return found if holds(set(found)) else None


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A memory written without a session gets a generated session and its strategy's type, is
    listed under that session and its actor beside a sibling, and is gone once deleted.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-memories.html
    """
    osm = ctx.client("opensearchmemory")
    actor = ctx.unique_name("guest-")

    space_id = osm.create_space(
        name=ctx.unique_name("sim2real-behav-osm-"),
        memoryStrategies=[
            {"type": "SEMANTIC", "name": _STRATEGY, "configuration": {"consolidationEnabled": False}}
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _delete_space(ctx, osm, sid))

    status = _wait_for(ctx, "the space to leave CREATING", lambda: _settled(osm, space_id))
    assert status == "ACTIVE", f"the space settled in {status!r}, expected 'ACTIVE'"

    written = osm.create_memory(
        spaceId=space_id, name=_STRATEGY, actorId=actor, content=_SEAT,
        metadata={"topic": "room"},
    )["memory"]
    generated = written["sessionId"]
    assert (written["name"], written["actorId"], written["spaceId"]) == (_STRATEGY, actor, space_id), (
        f"CreateMemory acknowledged {written!r}, not strategy {_STRATEGY!r} for the check's actor"
    )
    assert isinstance(generated, str) and _SESSION_ID.fullmatch(generated) and len(generated) <= 255, (
        f"the generated sessionId is not a 1-255 character id of letters, digits, '-' and '_': "
        f"{type(generated).__name__} of length {len(generated) if isinstance(generated, str) else 0}"
    )

    sibling = osm.create_memory(
        spaceId=space_id, name=_STRATEGY, actorId=actor, content=_MEAL,
        sessionId=ctx.unique_name("stay-"),
    )["memory"]
    assert sibling["sessionId"] != generated, (
        f"an explicit session and a generated one collided: {sibling['sessionId']!r}"
    )

    memory = _wait_for(ctx, "the memory to be indexed", lambda: _memory(osm, space_id, written["memoryId"]))
    meta = memory["systemMetadata"]
    seen = (memory["content"], memory["memoryType"], memory["strategyName"], meta["actorId"],
            meta["sessionId"], memory["metadata"])
    expected = (_SEAT, "SEMANTIC", _STRATEGY, actor, generated, {"topic": "room"})
    assert seen == expected, f"GetMemory returned {seen!r}, expected {expected!r}"
    stamps = (meta["createdAt"], meta["updatedAt"])
    assert all(isinstance(t, datetime) and t.tzinfo is not None for t in stamps), (
        f"GetMemory's createdAt and updatedAt are not timezone-aware date-times: {stamps!r}"
    )
    assert meta["updatedAt"] >= meta["createdAt"], (
        f"updatedAt {meta['updatedAt']!r} is earlier than createdAt {meta['createdAt']!r}"
    )

    both = {written["memoryId"], sibling["memoryId"]}
    by_actor = _wait_for(
        ctx, "both memories to list under the actor",
        lambda: _listing_when(osm, space_id, lambda ids: ids == both, actorIds=[actor]),
    )
    leaked = [m for m, item in by_actor.items() if "content" in item]
    assert not leaked, f"ListMemories returned content for {len(leaked)} memory(ies); it lists summaries"
    by_session = _wait_for(
        ctx, "the generated session's listing",
        lambda: _listing_when(osm, space_id, bool, sessionIds=[generated]),
    )
    assert set(by_session) == {written["memoryId"]}, (
        f"the generated session lists {len(by_session)} memory(ies), expected only the one written to it"
    )

    deleted = osm.delete_memory(spaceId=space_id, memoryId=written["memoryId"])
    assert deleted["memoryId"] == written["memoryId"], "DeleteMemory echoed another memory id"
    _wait_for(
        ctx, "GetMemory to stop finding the deleted memory",
        lambda: True if _memory(osm, space_id, written["memoryId"]) is None else None,
    )
    got = _error(lambda: osm.get_memory(spaceId=space_id, memoryId=written["memoryId"]))
    assert got == ("ResourceNotFoundException", "No memory with the requested id exists in the space."), (
        f"GetMemory of the deleted memory gave {got!r}"
    )
    remaining = _wait_for(
        ctx, "the deleted memory to leave the actor's listing",
        lambda: _listing_when(
            osm, space_id, lambda ids: written["memoryId"] not in ids, actorIds=[actor]
        ),
    )
    assert set(remaining) == {sibling["memoryId"]}, (
        f"after the delete the actor lists {len(remaining)} memory(ies), expected only the sibling"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
