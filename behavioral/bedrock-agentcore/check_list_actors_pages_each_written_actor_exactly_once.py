"""list-actors-pages-each-written-actor-exactly-once."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-actors-pages-each-written-actor-exactly-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_GONE = "ResourceNotFoundException"


def _wait_for(read, done, *, budget_s, what):
    """Re-read until ``done`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still not reached after {budget_s:.0f}s, last {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _memory_status(control, memory_id):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _drop_memory(control, memory_id):
    """Delete the memory once it is out of a transition, then wait until a read says it is gone."""
    _wait_for(lambda: _memory_status(control, memory_id),
              lambda s: s not in ("CREATING", "UPDATING"), budget_s=300, what="memory settle")
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    _wait_for(lambda: _memory_status(control, memory_id), lambda s: s is None,
              budget_s=300, what="memory deletion")


def _new_memory(ctx, control):
    name = "sim2real_" + ctx.unique_name("").replace("-", "")
    memory = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"CreateMemory returned a {len(memory_id)}-character id that is not the memory name, "
        "a hyphen and 10 alphanumerics"
    )
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    status = _wait_for(lambda: _memory_status(control, memory_id),
                       lambda s: s not in ("CREATING",), budget_s=300, what="memory activation")
    assert status == "ACTIVE", f"the new memory settled in status {status!r}, expected 'ACTIVE'"
    return memory_id


def _walk(data, memory_id, page_size):
    """Every page ListActors hands out at ``page_size``, following nextToken to the end."""
    pages = []
    token = None
    for _ in range(25):
        args = {"memoryId": memory_id, "maxResults": page_size}
        if token:
            args["nextToken"] = token
        resp = data.list_actors(**args)
        pages.append([a["actorId"] for a in resp["actorSummaries"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListActors still returned a nextToken after 25 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Actors written through CreateEvent appear in ListActors, and paging one actor at a time
    hands out each of them exactly once before nextToken runs out.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    before = [a for page in _walk(data, memory_id, 100) for a in page]
    assert before == [], f"a memory with no events listed actors {before!r}"

    stem = ctx.unique_name("").replace("-", "")
    actors = [f"reader{n}{stem}" for n in ("one", "two", "three")]
    for n, actor in enumerate(actors):
        written = data.create_event(
            memoryId=memory_id, actorId=actor, sessionId=f"visit{n}{stem}",
            eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
            payload=[{"conversational": {"content": {"text": f"note {n}"}, "role": "USER"}}],
        )["event"]
        assert written["actorId"] == actor, (
            f"CreateEvent stored actorId {written['actorId']!r}, expected {actor!r}"
        )

    whole = _wait_for(lambda: [a for page in _walk(data, memory_id, 100) for a in page],
                      lambda ids: set(actors) <= set(ids), budget_s=60,
                      what="all three actors listed")
    assert sorted(whole) == sorted(actors), (
        f"one unpaged ListActors returned {sorted(whole)!r}, expected exactly {sorted(actors)!r}"
    )

    pages = _walk(data, memory_id, 1)
    oversized = [p for p in pages if len(p) > 1]
    assert oversized == [], f"maxResults=1 still returned pages of {[len(p) for p in oversized]!r}"
    paged = [a for page in pages for a in page]
    assert sorted(paged) == sorted(actors), (
        f"paging one actor at a time yielded {paged!r} over {len(pages)} page(s), expected each "
        f"of {sorted(actors)!r} exactly once"
    )

    two = _walk(data, memory_id, 2)
    assert all(len(p) <= 2 for p in two), (
        f"maxResults=2 returned page sizes {[len(p) for p in two]!r}, expected none above 2"
    )
    assert sorted(a for p in two for a in p) == sorted(actors), (
        f"maxResults=2 paging yielded {two!r}, expected each of {sorted(actors)!r} exactly once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
