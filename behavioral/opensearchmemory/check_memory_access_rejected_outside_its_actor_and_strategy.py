"""memory-access-rejected-outside-its-actor-and-strategy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-access-rejected-outside-its-actor-and-strategy"
GROUP = "memories"
SERVICES = ["opensearchmemory"]

_OWNED = "itinerary-facts"
_OTHER = "itinerary-recaps"
_TEXT = "The passenger keeps a folding bicycle in checked luggage."
_NOT_FOUND_READ = "No memory with the requested id exists in the space."
_NOT_FOUND_DELETE = "No memory record "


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


def _status(osm, space_id: str):
    """The space's status, or None while GetSpace does not find it."""
    try:
        return osm.get_space(spaceId=space_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _ready(osm, space_id: str):
    """The space's status once creation has finished, else None."""
    status = _status(osm, space_id)
    return None if status in (None, "CREATING") else status


def _remove_space(ctx, osm, space_id: str) -> None:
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
        ctx, f"space {space_id} to be deleted",
        lambda: True if _status(osm, space_id) is None else None, floor_s=45.0,
    )


def _read(osm, space_id: str, memory_id: str, **scope):
    """GetMemory's memory under ``scope``, or None when it answers not found."""
    try:
        return osm.get_memory(spaceId=space_id, memoryId=memory_id, **scope)["memory"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMemory and DeleteMemory scoped to another actor or another declared strategy answer not
    found and change nothing, while the owner's scope reads and then deletes the memory.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-memories.html
    """
    osm = ctx.client("opensearchmemory")
    owner = ctx.unique_name("passenger-")
    stranger = ctx.unique_name("passenger-")
    plain = {"consolidationEnabled": False}

    space_id = osm.create_space(
        name=ctx.unique_name("sim2real-behav-osm-"),
        memoryStrategies=[
            {"type": "SEMANTIC", "name": _OWNED, "configuration": plain},
            {"type": "SEMANTIC", "name": _OTHER, "configuration": plain},
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove_space(ctx, osm, sid))

    status = _wait_for(ctx, "the space to finish creating", lambda: _ready(osm, space_id))
    assert status == "ACTIVE", f"the space settled in {status!r}, expected 'ACTIVE'"

    memory_id = osm.create_memory(
        spaceId=space_id, name=_OWNED, actorId=owner, content=_TEXT,
        sessionId=ctx.unique_name("journey-"),
    )["memory"]["memoryId"]
    owned = {"actorId": owner, "strategyName": _OWNED}
    control = _wait_for(
        ctx, "the owner's scoped read to find the memory",
        lambda: _read(osm, space_id, memory_id, **owned),
    )
    assert control["content"] == _TEXT, f"the owner's scoped read returned {control['content']!r}"

    for scope in ({"actorId": stranger}, {"strategyName": _OTHER}):
        got = _error(lambda s=scope: osm.get_memory(spaceId=space_id, memoryId=memory_id, **s))
        assert got == ("ResourceNotFoundException", _NOT_FOUND_READ), (
            f"GetMemory scoped to {sorted(scope)} outside the memory's owner gave {got!r}"
        )

    for scope in ({"actorId": stranger}, {"strategyName": _OTHER}):
        code, message = _error(
            lambda s=scope: osm.delete_memory(spaceId=space_id, memoryId=memory_id, **s)
        )
        assert code == "ResourceNotFoundException" and message.startswith(_NOT_FOUND_DELETE), (
            f"DeleteMemory scoped to {sorted(scope)} outside the memory's owner gave code {code!r}, "
            f"message starting {message[:len(_NOT_FOUND_DELETE)]!r}"
        )
        survivor = _read(osm, space_id, memory_id)
        assert survivor is not None and survivor["content"] == _TEXT, (
            f"after the delete scoped to {sorted(scope)} was refused, GetMemory returned "
            f"{survivor!r}, expected the memory unchanged"
        )

    deleted = osm.delete_memory(spaceId=space_id, memoryId=memory_id, **owned)
    assert deleted["memoryId"] == memory_id, "DeleteMemory in the owner's scope echoed another id"
    _wait_for(
        ctx, "GetMemory to stop finding the deleted memory",
        lambda: True if _read(osm, space_id, memory_id) is None else None,
    )
    gone = _error(lambda: osm.get_memory(spaceId=space_id, memoryId=memory_id, **owned))
    assert gone == ("ResourceNotFoundException", _NOT_FOUND_READ), (
        f"the owner's read of the deleted memory gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
