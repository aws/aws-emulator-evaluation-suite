"""list-events-branch-filter-scopes-events-to-the-named-branch."""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-branch-filter-scopes-events-to-the-named-branch"
GROUP = "memory-branching"
SERVICES = ["bedrock-agentcore"]

_ACTOR = "branch-reader"
_BRANCH = "edited-reply"


def _wait_memory_settled(control, memory_id: str, budget_s: float) -> str:
    """Poll GetMemory until the memory leaves CREATING; return the status it settled on."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _drop_memory(ctx, control, memory_id: str) -> None:
    """Delete the memory once it has left CREATING; gone already counts as done."""
    try:
        _wait_memory_settled(control, memory_id, min(40.0, (ctx.time_left() or 40.0) - 5))
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(agentcore, memory_id: str, session: str, **extra) -> list:
    """Every event ListEvents returns for the session, following nextToken."""
    events, token = [], None
    while True:
        kwargs = dict(memoryId=memory_id, actorId=_ACTOR, sessionId=session, maxResults=100)
        if token:
            kwargs["nextToken"] = token
        page = agentcore.list_events(**kwargs, **extra)
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events


def _say(agentcore, memory_id, session, when, role, text, branch=None) -> str:
    kwargs = dict(
        memoryId=memory_id,
        actorId=_ACTOR,
        sessionId=session,
        eventTimestamp=when,
        payload=[{"conversational": {"content": {"text": text}, "role": role}}],
    )
    if branch:
        kwargs["branch"] = branch
    return agentcore.create_event(**kwargs)["event"]["eventId"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An event forked from an earlier turn lives on its own branch: a branch filter without
    parents returns only the fork, with parents it adds the root's main-branch history.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/short-term-create-event.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    name = "sim2real_" + uuid.uuid4().hex[:20]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(ctx, control, mid))
    status = _wait_memory_settled(control, memory_id, min(300.0, (ctx.time_left() or 300.0) - 60))
    assert status == "ACTIVE", f"memory settled on {status!r}, expected ACTIVE"

    session = "branch-" + uuid.uuid4().hex[:16]
    base = datetime.now(timezone.utc) - timedelta(minutes=5)
    first = _say(agentcore, memory_id, session, base, "USER", "pick a colour")
    assert re.fullmatch(r"[0-9]+#[a-fA-F0-9]+", first), (
        f"first eventId is not <digits>#<hex> (length {len(first)})"
    )
    second = _say(agentcore, memory_id, session, base + timedelta(seconds=1), "ASSISTANT", "blue")
    third = _say(agentcore, memory_id, session, base + timedelta(seconds=2), "USER", "why blue")
    fork = _say(
        agentcore, memory_id, session, base + timedelta(seconds=3), "ASSISTANT", "green",
        branch={"name": _BRANCH, "rootEventId": first},
    )

    got = agentcore.get_event(memoryId=memory_id, actorId=_ACTOR, sessionId=session, eventId=fork)
    assert got["event"].get("branch") == {"name": _BRANCH, "rootEventId": first}, (
        f"forked event reads back branch {got['event'].get('branch')!r}"
    )

    only_branch = _listed(
        agentcore, memory_id, session,
        filter={"branch": {"name": _BRANCH, "includeParentBranches": False}},
    )
    assert [e["eventId"] for e in only_branch] == [fork], (
        f"branch filter without parents listed {[e['eventId'] for e in only_branch]!r}, "
        f"expected only the forked event"
    )
    assert only_branch[0]["payload"][0]["conversational"]["content"]["text"] == "green", (
        f"forked event payload was {only_branch[0]['payload']!r}"
    )

    with_parents = _listed(
        agentcore, memory_id, session,
        filter={"branch": {"name": _BRANCH, "includeParentBranches": True}},
    )
    with_ids = {e["eventId"] for e in with_parents}
    assert with_ids == {fork, first}, (
        f"branch filter with parents listed {len(with_ids)} events; fork present={fork in with_ids}, "
        f"root present={first in with_ids}, later main turns present="
        f"{sorted(x in with_ids for x in (second, third))!r}"
    )

    everything = {e["eventId"] for e in _listed(agentcore, memory_id, session)}
    assert everything == {first, second, third, fork}, (
        f"unfiltered listing held {len(everything)} events, expected the 3 main turns and the fork"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
