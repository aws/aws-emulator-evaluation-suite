"""search-memories-actor-id-filter-in-query-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-memories-actor-id-filter-in-query-rejected"
GROUP = "memory-search"
SERVICES = ["opensearchmemory"]

_INDEX_WAIT_S = 240.0
_STRATEGY = "notes"
_ID_SHAPE = re.compile(r"[!-~]{1,128}")


def _wait_s(ctx, cap_s: float, keep_s: float = 90.0) -> float:
    """At most ``cap_s``, keeping ``keep_s`` of the runner's remaining time for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - keep_s))


def _space(osm, space_id: str):
    try:
        return osm.get_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_space(ctx, osm, space_id: str) -> None:
    """DeleteSpace, retried with backoff while busy, then GetSpace polled until not found."""
    end = time.monotonic() + _wait_s(ctx, 180.0, keep_s=5.0)
    pause = 1.0
    for attempt in range(10):
        try:
            osm.delete_space(spaceId=space_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9 or time.monotonic() > end:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    while _space(osm, space_id) is not None:
        if time.monotonic() > end:
            raise AssertionError("space still readable after its delete was accepted")
        time.sleep(2)


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success fails the check, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the search was expected to be refused but answered {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchMemories refuses a bool filter term on system_metadata.actor_id (actorId is the only
    actor filter) with ValidationException nonFilterableField, while the same bool filter term on a
    metadata key is honoured and the query without a filter returns the actor's memory.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-search.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-search-"),
        memoryStrategies=[{"type": "SEMANTIC", "name": _STRATEGY}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _drop_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace spaceId of length {len(space_id)} is not sp- plus 12 hex digits"
    )

    end = time.monotonic() + _wait_s(ctx, 240.0)
    while True:
        status = (_space(osm, space_id) or {}).get("status")
        if status == "ACTIVE":
            break
        if status == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"space did not reach ACTIVE; it reads {status!r}")
        time.sleep(2)

    actor = "kayaker-" + space_id[3:]
    written = osm.create_memory(
        spaceId=space_id, name=_STRATEGY, actorId=actor,
        content="The user owns a red sea kayak.", metadata={"hull": "red"},
    )["memory"]
    memory_id = written["memoryId"]
    assert _ID_SHAPE.fullmatch(memory_id), (
        f"CreateMemory memoryId of length {len(memory_id)} is not 1-128 printable characters"
    )

    def bool_query(*filters: dict) -> dict:
        clauses = {"must": [{"match": {"memory_text": "kayak"}}]}
        if filters:
            clauses["filter"] = list(filters)
        return {"bool": clauses}

    plain = bool_query()
    filtered = bool_query({"term": {"system_metadata.actor_id": actor}})

    def found(query: dict | None = None) -> list:
        page = osm.search_memories(spaceId=space_id, actorId=actor, query=query or plain)
        return [m["memoryId"] for m in page["memories"]]

    # The written memory is indexed asynchronously: the positive control polls until it is found.
    end = time.monotonic() + _wait_s(ctx, _INDEX_WAIT_S)
    while memory_id not in found():
        if time.monotonic() > end:
            raise AssertionError("the written memory never became searchable by its text")
        time.sleep(2)

    # The same bool filter term shape on a metadata key is accepted and, once the memory's metadata
    # is indexed, honoured.
    by_hull = bool_query({"term": {"metadata.hull": "red"}})
    end = time.monotonic() + _wait_s(ctx, _INDEX_WAIT_S)
    while (kept := found(by_hull)) != [memory_id]:
        if time.monotonic() > end:
            raise AssertionError(
                f"a filter term on the memory's own metadata value returned {len(kept)} result(s)"
            )
        time.sleep(2)
    dropped = found(bool_query({"term": {"metadata.hull": "blue"}}))
    assert dropped == [], (
        f"a filter term on a metadata value no memory carries returned {len(dropped)} result(s)"
    )

    err = _refusal(lambda: osm.search_memories(spaceId=space_id, actorId=actor, query=filtered))
    body = err.response
    got = (body["Error"]["Code"], body.get("reason"), body["ResponseMetadata"]["HTTPStatusCode"])
    assert got == ("ValidationException", "nonFilterableField", 400), (
        f"the actor_id filter was refused as {got!r}"
    )
    message = body["Error"]["Message"]
    assert "system_metadata.actor_id" in message, (
        f"the refusal message does not name the refused field: {message!r}"
    )

    again = found()
    assert again == [memory_id], (
        f"after the refusal the unfiltered search returned {len(again)} result(s), not the memory"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
