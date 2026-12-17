"""create-event-branch-from-unknown-root-event-rejected."""
from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-branch-from-unknown-root-event-rejected"
GROUP = "memory-branching"
SERVICES = ["bedrock-agentcore"]

_ACTOR = "fork-writer"
_EVENT_ID = re.compile(r"([0-9]+)#([a-fA-F0-9]+)")


def _memory_status_after_create(control, memory_id: str, budget_s: float) -> str:
    """The first GetMemory status other than CREATING, polled within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"memory never left CREATING in {budget_s:.0f}s")
        time.sleep(2)


def _remove_memory(ctx, control, memory_id: str) -> None:
    """DeleteMemory once the memory is out of CREATING; not-found means already gone."""
    try:
        _memory_status_after_create(control, memory_id, min(40.0, (ctx.time_left() or 40.0) - 5))
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {str(answer)[:200]}")


def _turn(text: str, role: str) -> list:
    return [{"conversational": {"content": {"text": text}, "role": role}}]


def _branch_events(agentcore, memory_id, session, branch_name) -> list:
    """Event ids ListEvents files under ``branch_name`` alone, following nextToken."""
    ids, token = [], None
    while True:
        kwargs = dict(
            memoryId=memory_id, actorId=_ACTOR, sessionId=session, maxResults=100,
            filter={"branch": {"name": branch_name, "includeParentBranches": False}},
        )
        if token:
            kwargs["nextToken"] = token
        page = agentcore.list_events(**kwargs)
        ids.extend(e["eventId"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A branch must fork from an event the session holds: CreateEvent naming a well-formed
    root id no event carries is refused and files nothing, while a real root is accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/short-term-create-event.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name="sim2real_" + uuid.uuid4().hex[:20], eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(ctx, control, mid))
    status = _memory_status_after_create(
        control, memory_id, min(300.0, (ctx.time_left() or 300.0) - 60)
    )
    assert status == "ACTIVE", f"memory settled on {status!r}, expected ACTIVE"

    session = "fork-" + uuid.uuid4().hex[:16]
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    root = agentcore.create_event(
        memoryId=memory_id, actorId=_ACTOR, sessionId=session, eventTimestamp=start,
        payload=_turn("which city", "USER"),
    )["event"]["eventId"]
    minted = _EVENT_ID.fullmatch(root)
    assert minted, f"root eventId is not <digits>#<hex> (length {len(root)})"

    # A root id in the event-id grammar that differs from the real root only in its hex part.
    stamp, digest = minted.groups()
    phantom = f"{stamp}#{'0' * len(digest)}"
    assert phantom != root, "the fabricated root id equals the real root id"

    code, message = _refusal(lambda: agentcore.create_event(
        memoryId=memory_id, actorId=_ACTOR, sessionId=session,
        eventTimestamp=start + timedelta(seconds=1), payload=_turn("lisbon", "ASSISTANT"),
        branch={"name": "orphan-fork", "rootEventId": phantom},
    ))
    assert code == "ValidationException", f"branch from an unknown root answered {code!r}"
    # The message names the run's own root id and session between a fixed prefix and suffix.
    assert (
        message.startswith(
            "Branch rootEventId must belong to the same session as the event being created. "
            "Root event '"
        )
        and message.endswith("'.")
        and phantom in message
        and session in message
    ), f"branch from an unknown root answered {message!r}"
    # The refused write must not have opened the branch: filtering on it is refused as unknown.
    unknown = _refusal(lambda: _branch_events(agentcore, memory_id, session, "orphan-fork"))
    assert unknown == ("ValidationException", "Branch not found for branch orphan-fork"), (
        f"listing the branch after the refused write answered {unknown!r}"
    )

    kept = agentcore.create_event(
        memoryId=memory_id, actorId=_ACTOR, sessionId=session,
        eventTimestamp=start + timedelta(seconds=1), payload=_turn("lisbon", "ASSISTANT"),
        branch={"name": "orphan-fork", "rootEventId": root},
    )["event"]["eventId"]
    assert _branch_events(agentcore, memory_id, session, "orphan-fork") == [kept], (
        "the same branch event forked from the real root was not listed on its branch"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
