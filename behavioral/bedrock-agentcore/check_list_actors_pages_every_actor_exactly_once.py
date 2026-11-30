"""list-actors-pages-every-actor-exactly-once."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-actors-pages-every-actor-exactly-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_ACTORS = ("actor-amber", "actor-birch", "actor-cedar")
_MEMORY_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")


def _poll(read, accept, *, limit_s, label):
    """Re-read every 2 s until ``accept``; raise on timeout quoting the final read."""
    stop = time.monotonic() + limit_s
    current = read()
    while not accept(current):
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not reached in {limit_s}s; last {current!r}")
        time.sleep(2)
        current = read()
    return current


def _memory_state(control, memory_id):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _delete_memory(control, memory_id):
    """Delete after CREATING ends and block until the memory is gone."""
    _poll(lambda: _memory_state(control, memory_id), lambda s: s != "CREATING",
          limit_s=300, label="memory out of CREATING")
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _memory_state(control, memory_id), lambda s: s == "ABSENT",
          limit_s=300, label="memory deleted")


def _walk(data, memory_id):
    """Every page of ListActors at one actor per page, as a list of per-page actor lists."""
    pages, token = [], None
    for _ in range(10):
        kwargs = {"memoryId": memory_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        reply = data.list_actors(**kwargs)
        pages.append([a["actorId"] for a in reply["actorSummaries"]])
        token = reply.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListActors still issued a nextToken after 10 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListActors at maxResults=1 walks a memory's actors one per page by nextToken, each actor
    exactly once, and the last page carries no nextToken.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_ListActors.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory = control.create_memory(
        name=ctx.unique_name("sim2real").replace("-", "_")[:48],
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _delete_memory(control, mid))
    assert _MEMORY_ID.match(memory_id), f"memory id {memory_id!r} does not match the model pattern"
    state = _poll(lambda: _memory_state(control, memory_id),
                  lambda s: s in ("ACTIVE", "FAILED"), limit_s=300, label="memory ACTIVE")
    assert state == "ACTIVE", f"memory finished as {state!r}, expected 'ACTIVE'"

    for actor in _ACTORS:
        data.create_event(
            memoryId=memory_id, actorId=actor, sessionId="shared-session",
            eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
            payload=[{"conversational": {"content": {"text": f"{actor} checks in"},
                                         "role": "USER"}}],
        )

    whole = _poll(
        lambda: data.list_actors(memoryId=memory_id, maxResults=100),
        lambda r: {a["actorId"] for a in r["actorSummaries"]} == set(_ACTORS),
        limit_s=60, label="all three actors in one page",
    )
    assert not whole.get("nextToken"), (
        f"a single page holding all {len(_ACTORS)} actors still carried a nextToken"
    )

    pages = _walk(data, memory_id)
    assert all(len(p) <= 1 for p in pages), f"maxResults=1 pages held {pages!r}"
    flat = [actor for page in pages for actor in page]
    assert len(flat) == len(set(flat)), f"an actor repeated across pages: {flat!r}"
    assert set(flat) == set(_ACTORS), (
        f"paging listed {sorted(flat)!r}, expected exactly {sorted(_ACTORS)!r}"
    )
    assert len([p for p in pages if p]) == len(_ACTORS), (
        f"{len(_ACTORS)} actors at one per page came back as pages {pages!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
