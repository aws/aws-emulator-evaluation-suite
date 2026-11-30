"""list-sessions-pages-sessions-written-just-before."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-pages-sessions-written-just-before"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]


def _until(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _remove_memory(control, memory_id: str) -> None:
    """Ask for the delete once the memory is settled, then wait for GetMemory's not-found."""
    deadline = time.monotonic() + 300
    requested = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and status in ("ACTIVE", "FAILED"):
            control.delete_memory(memoryId=memory_id)
            requested = True
        time.sleep(2)
    raise AssertionError("memory was still readable 300s after its delete was requested")


def _new_memory(ctx, control) -> str:
    name = "simrealsesspg" + ctx.unique_name("").replace("-", "")[:24]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    status = _until(
        lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        budget_s=300,
        what="the new memory leaving CREATING",
    )
    assert status == "ACTIVE", f"memory settled in {status!r}, expected 'ACTIVE'"
    return memory_id


def _say(data, memory_id: str, actor: str, session: str, text: str) -> None:
    """One USER turn in ``session``, retried only while a just-ACTIVE memory refuses writes."""
    for attempt in range(10):
        try:
            data.create_event(
                memoryId=memory_id, actorId=actor, sessionId=session,
                eventTimestamp=dt.datetime.now(dt.timezone.utc),
                payload=[{"conversational": {"content": {"text": text}, "role": "USER"}}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "not active" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateEvent kept refusing the ACTIVE memory as not active")


def _pages(data, memory_id: str, actor: str) -> list[list[dict]]:
    """ListSessions one session per page, following nextToken until a page carries none."""
    pages: list[list[dict]] = []
    kwargs = {"memoryId": memory_id, "actorId": actor, "maxResults": 1}
    for _ in range(15):
        page = data.list_sessions(**kwargs)
        pages.append(page["sessionSummaries"])
        if not page.get("nextToken"):
            return pages
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError(f"ListSessions still issued a nextToken after 15 pages: {pages!r}")


def _ids(pages: list[list[dict]]) -> list[str]:
    return [s["sessionId"] for page in pages for s in page]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessions lists each session an actor wrote to moments before, one per page across
    nextToken pages, each exactly once and only under that actor, and picks up a later session.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _new_memory(ctx, control)
    suffix = ctx.unique_name("").replace("-", "")[-12:]
    actor = f"reader{suffix}"
    other = f"writer{suffix}"
    early = [f"morning{suffix}", f"noon{suffix}", f"evening{suffix}"]
    elsewhere = f"dusk{suffix}"
    written_from = dt.datetime.now(dt.timezone.utc)
    for i, session in enumerate(early):
        _say(data, memory_id, actor, session, f"note number {i}")
    _say(data, memory_id, other, elsewhere, "a note from someone else")

    pages = _until(
        lambda: _pages(data, memory_id, actor),
        lambda p: set(_ids(p)) == set(early),
        budget_s=90,
        what="the three sessions just written appearing in ListSessions",
    )
    listed_until = dt.datetime.now(dt.timezone.utc)
    listed = _ids(pages)
    assert sorted(listed) == sorted(early), f"a session repeated or went missing: {listed!r}"
    sizes = [len(p) for p in pages]
    assert all(n <= 1 for n in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    # Generous slack absorbs clock skew between this host and the service.
    low = written_from - dt.timedelta(minutes=5)
    high = listed_until + dt.timedelta(minutes=5)
    for summary in (s for page in pages for s in page):
        assert summary["actorId"] == actor, (
            f"session {summary['sessionId']!r} listed under actorId {summary['actorId']!r}, "
            f"expected {actor!r}"
        )
        created = summary["createdAt"]
        assert isinstance(created, dt.datetime) and created.tzinfo is not None, (
            f"createdAt of {summary['sessionId']!r} is {created!r}, not a zoned timestamp"
        )
        assert low <= created <= high, (
            f"createdAt of {summary['sessionId']!r} is {created.isoformat()}, outside the "
            f"writes' window {low.isoformat()}..{high.isoformat()}"
        )

    theirs = _until(
        lambda: _ids(_pages(data, memory_id, other)),
        lambda ids: elsewhere in ids,
        budget_s=90,
        what="the second actor's session appearing in ListSessions",
    )
    assert theirs == [elsewhere], (
        f"ListSessions for the second actor returned {theirs!r}, expected only {[elsewhere]!r}"
    )

    late = f"midnight{suffix}"
    _say(data, memory_id, actor, late, "a later note")
    after = _until(
        lambda: _ids(_pages(data, memory_id, actor)),
        lambda ids: late in ids,
        budget_s=90,
        what="the session written after the first listing appearing in ListSessions",
    )
    assert sorted(after) == sorted(early + [late]), (
        f"after the fourth write ListSessions returned {after!r}, expected exactly "
        f"{sorted(early + [late])!r} and nothing of the second actor's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
