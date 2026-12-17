"""semantic-strategy-extracts-stated-fact-into-searchable-memory."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "semantic-strategy-extracts-stated-fact-into-searchable-memory"
GROUP = "memory-extraction"
SERVICES = ["opensearchmemory"]

# Extraction runs in the background after the trigger fires; this bounds the whole wait.
_EXTRACTION_BUDGET_S = 600.0
_SPACE_BUDGET_S = 240.0
_STRATEGY = "user-facts"
_FACT_WORD = "biscuit"
_ID_SHAPE = re.compile(r"[!-~]{1,128}")


def _seconds(ctx, cap_s: float, reserve_s: float = 90.0, floor_s: float = 30.0) -> float:
    """A wait no longer than ``cap_s`` that leaves ``reserve_s`` of the runner's time for cleanup."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _read_space(osm, space_id: str):
    """GetSpace, or None when the space reads as not found."""
    try:
        return osm.get_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_active(ctx, osm, space_id: str) -> dict:
    stop = time.monotonic() + _seconds(ctx, _SPACE_BUDGET_S)
    seen = None
    while True:
        seen = _read_space(osm, space_id)
        status = None if seen is None else seen["status"]
        if status == "ACTIVE":
            return seen
        if status == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"space did not reach ACTIVE; it reads {status!r}")
        time.sleep(2)


def _remove_space(ctx, osm, space_id: str) -> None:
    """Delete the space (retrying while it is busy) and poll GetSpace until it is not found."""
    stop = time.monotonic() + _seconds(ctx, 180.0, reserve_s=5.0)
    delay = 1.0
    for attempt in range(10):
        try:
            osm.delete_space(spaceId=space_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9 or time.monotonic() > stop:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    while _read_space(osm, space_id) is not None:
        if time.monotonic() > stop:
            raise AssertionError("space still readable after DeleteSpace was accepted")
        time.sleep(2)


def _actor_memories(osm, space_id: str, actor: str) -> list:
    """Every ListMemories entry owned by ``actor``, across pages."""
    found, token = [], None
    for _ in range(10):
        req = {"spaceId": space_id, "actorIds": [actor], "maxResults": 100}
        if token:
            req["nextToken"] = token
        page = osm.list_memories(**req)
        found.extend(page["memories"])
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListMemories still returned a nextToken after 10 pages")


def _search(osm, space_id: str, actor: str, word: str) -> list:
    return osm.search_memories(
        spaceId=space_id, actorId=actor, query={"match": {"memory_text": word}}, maxResults=10
    )["memories"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A SEMANTIC strategy turns a fact the user states in a conversation event into a memory of
    that actor, which ListMemories lists and a SearchMemories match returns with a positive score
    and its source event; the same search before any event, or for another actor, returns nothing.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-strategies.html
    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-memories.html
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-osm-facts-")

    made = osm.create_space(
        name=name,
        memoryStrategies=[{
            "type": "SEMANTIC",
            "name": _STRATEGY,
            "configuration": {"extractEveryNMessages": 2, "idleTimeoutSeconds": 5},
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace returned a spaceId of length {len(space_id)}, not sp- plus 12 hex digits"
    )
    assert made["status"] in ("CREATING", "ACTIVE"), f"CreateSpace status was {made['status']!r}"

    space = _until_active(ctx, osm, space_id)
    declared = [(s["type"], s["name"]) for s in space["memoryStrategies"]]
    assert declared == [("SEMANTIC", _STRATEGY)], f"GetSpace lists strategies {declared!r}"

    actor = "owner-" + space_id[3:]
    stranger = "other-" + space_id[3:]
    session = "chat-" + space_id[3:]

    before = _search(osm, space_id, actor, _FACT_WORD)
    assert before == [], f"a space with no memories returned {len(before)} search result(s)"
    listed_before = _actor_memories(osm, space_id, actor)
    assert listed_before == [], f"a space with no events listed {len(listed_before)} memories"

    event = osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session,
        payload={"conversational": {"unified": {"source": {"object": {"messages": [
            {"role": "USER", "content": {"text": "My cat is named Biscuit and she is four."}},
            {"role": "ASSISTANT", "content": {"text": "Biscuit sounds lovely, I will remember."}},
        ]}}}}},
    )["event"]
    event_id = event["eventId"]
    assert _ID_SHAPE.fullmatch(event_id), (
        f"CreateEvent eventId of length {len(event_id)} is not 1-128 printable characters"
    )
    assert (event["spaceId"], event["actorId"], event["sessionId"]) == (space_id, actor, session), (
        "CreateEvent echoed a different space, actor or session: "
        f"{event['actorId']!r}/{event['sessionId']!r}"
    )

    # Extraction and indexing are asynchronous: poll the search until the fact is found.
    stop = time.monotonic() + _seconds(ctx, _EXTRACTION_BUDGET_S)
    hits: list = []
    while True:
        hits = [h for h in _search(osm, space_id, actor, _FACT_WORD)
                if _FACT_WORD in h["content"].casefold()]
        if hits:
            break
        if time.monotonic() > stop:
            listed = _actor_memories(osm, space_id, actor)
            raise AssertionError(
                f"no memory mentioning the stated fact became searchable; ListMemories holds "
                f"{len(listed)} memories for the actor"
            )
        time.sleep(2)

    hit = hits[0]
    memory_id = hit["memoryId"]
    assert _ID_SHAPE.fullmatch(memory_id), (
        f"SearchMemories memoryId of length {len(memory_id)} is not 1-128 printable characters"
    )
    assert (hit["memoryType"], hit["strategyName"]) == ("SEMANTIC", _STRATEGY), (
        f"the memory came from {hit['memoryType']!r}/{hit['strategyName']!r}"
    )
    assert isinstance(hit["score"], float) and hit["score"] > 0, (
        f"the matching memory's relevance score was {hit.get('score')!r}"
    )
    assert event_id in hit["sourceEventIds"], (
        f"the memory names {len(hit['sourceEventIds'])} source event(s), not the event sent"
    )
    owner = hit["systemMetadata"]
    assert (owner["actorId"], owner["sessionId"]) == (actor, session), (
        f"the memory belongs to {owner['actorId']!r}/{owner.get('sessionId')!r}"
    )

    stop = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        listed = {m["memoryId"]: m for m in _actor_memories(osm, space_id, actor)}
        if memory_id in listed or time.monotonic() > stop:
            break
        time.sleep(2)
    assert memory_id in listed, (
        f"ListMemories for the actor holds {len(listed)} memories but not the searched one"
    )
    entry = listed[memory_id]
    assert (entry["memoryType"], entry["strategyName"]) == ("SEMANTIC", _STRATEGY), (
        f"ListMemories shows the memory as {entry['memoryType']!r}/{entry['strategyName']!r}"
    )
    assert "content" not in entry and "score" not in entry, (
        f"a ListMemories entry carried members {sorted(entry)!r}"
    )

    full = osm.get_memory(spaceId=space_id, memoryId=memory_id)["memory"]
    assert full["content"] == hit["content"], "GetMemory content differs from the search result"

    elsewhere = _search(osm, space_id, stranger, _FACT_WORD)
    assert elsewhere == [], f"a search for another actor returned {len(elsewhere)} memories"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
