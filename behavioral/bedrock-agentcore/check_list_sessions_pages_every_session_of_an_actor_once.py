"""list-sessions-pages-every-session-of-an-actor-once."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-pages-every-session-of-an-actor-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]


def _gone_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of a transition, then wait until GetMemory misses it."""
    deadline = time.monotonic() + 300.0
    asked = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "UPDATING", "DELETING"):
            control.delete_memory(memoryId=memory_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory teardown stopped at status {status!r}")
        time.sleep(2.0)


def _active_memory(ctx, control) -> str:
    name = "simparitypages" + "".join(c for c in ctx.unique_name("m") if c.isalnum())[:30]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda: _gone_memory(control, memory_id))
    deadline = time.monotonic() + 240.0
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return memory_id
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"memory settled at {status!r}, expected 'ACTIVE'")
        time.sleep(2.0)


def _write_event(data, memory_id: str, actor: str, session: str) -> None:
    """One conversational event; the first writes may land before the data plane takes them."""
    delay = 2.0
    for attempt in range(10):
        try:
            data.create_event(
                memoryId=memory_id,
                actorId=actor,
                sessionId=session,
                eventTimestamp=dt.datetime.now(dt.timezone.utc),
                payload=[{"conversational": {"role": "USER", "content": {"text": f"hello from {session}"}}}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _pages(data, memory_id: str, actor: str, size: int) -> list[list[str]]:
    """ListSessions for one actor, one list per page, following nextToken to the last page."""
    out: list[list[str]] = []
    token = None
    for _ in range(12):
        request = {"memoryId": memory_id, "actorId": actor, "maxResults": size}
        if token:
            request["nextToken"] = token
        answer = data.list_sessions(**request)
        out.append([s["sessionId"] for s in answer["sessionSummaries"]])
        token = answer.get("nextToken")
        if not token:
            return out
    raise AssertionError(f"ListSessions still issued a nextToken after 12 pages: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessions at maxResults=1 pages through one actor's sessions with a nextToken per page,
    each session exactly once, and none of another actor's sessions in the same memory.
    """
    data = ctx.client("bedrock-agentcore")
    control = ctx.client("bedrock-agentcore-control")

    memory_id = _active_memory(ctx, control)
    suffix = "".join(c for c in ctx.unique_name("s") if c.isalnum())[-12:]
    actor = f"reader{suffix}"
    other = f"bystander{suffix}"
    sessions = [f"chat{n}{suffix}" for n in ("one", "two", "three")]
    for session in sessions:
        _write_event(data, memory_id, actor, session)
    _write_event(data, memory_id, other, f"chatfour{suffix}")

    deadline = time.monotonic() + 60.0
    while True:
        pages = _pages(data, memory_id, actor, 1)
        listed = [sid for page in pages for sid in page]
        if set(listed) >= set(sessions) or time.monotonic() > deadline:
            break
        time.sleep(2.0)

    oversized = [page for page in pages if len(page) > 1]
    assert not oversized, f"maxResults=1 pages carried more than one session: {oversized!r}"
    assert len(listed) == len(set(listed)), f"a session appeared on two pages: {pages!r}"
    assert sorted(listed) == sorted(sessions), (
        f"the pages held {sorted(listed)!r}, expected exactly the actor's sessions {sorted(sessions)!r}"
    )

    whole = _pages(data, memory_id, actor, 100)
    assert len(whole) == 1 and sorted(whole[0]) == sorted(sessions), (
        f"one maxResults=100 page should hold the actor's 3 sessions with no nextToken; got {whole!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
