"""event-calls-on-deleted-space-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-calls-on-deleted-space-rejected"
GROUP = "space-events"
SERVICES = ["opensearchmemory"]


def _budget(ctx, floor_s: float = 60.0, cap_s: float = 240.0) -> float:
    """How long one wait may run: the runner's remaining time less a margin, with a floor."""
    left = ctx.time_left()
    return min(cap_s, max(floor_s, (left or cap_s) - 30.0))


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _read_space(osm, space_id: str):
    """GetSpace for ``space_id``, None when it is not found."""
    try:
        return osm.get_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None


def _until_active(ctx, osm, space_id: str) -> None:
    """Wait for ACTIVE; right after CreateSpace the space can briefly be not found."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        space = _read_space(osm, space_id)
        status = None if space is None else space["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED":
            raise AssertionError(f"space provisioning FAILED: {space.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"space did not reach ACTIVE; last status {status!r}")
        time.sleep(2)


def _until_not_found(ctx, osm, space_id: str) -> None:
    """Wait until GetSpace no longer finds the deleted space."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        space = _read_space(osm, space_id)
        if space is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted space still reads as {space['status']!r}")
        time.sleep(2)


def _remove_space(ctx, osm, space_id: str) -> None:
    """Delete the space when it allows it, then wait until it is not found."""
    deadline = time.monotonic() + _budget(ctx, floor_s=30.0)
    for _ in range(10):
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
    _until_not_found(ctx, osm, space_id)


def _turns(text: str) -> dict:
    return {"conversational": {"unified": {"source": {"object": {
        "messages": [{"role": "USER", "content": {"text": text}}]
    }}}}}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An event readable while its space exists is refused as not found once the space is
    deleted, and writing a new event to the deleted space is refused the same way.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    space = osm.create_space(
        name=ctx.unique_name("sim2real-behav-osmdel-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = space["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace spaceId of length {len(space_id)} is not sp- and 12 lowercase hex characters"
    )
    _until_active(ctx, osm, space_id)

    actor = "member-" + space_id[3:]
    session = "chat-" + space_id[3:]
    event_id = osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session, infer=False,
        payload=_turns("Remind me which invoice is overdue."),
    )["event"]["eventId"]
    assert isinstance(event_id, str) and 1 <= len(event_id) <= 128, (
        f"CreateEvent eventId is {type(event_id).__name__} of length {len(event_id or '')}, "
        "not a 1-128 character string"
    )

    control = osm.get_event(spaceId=space_id, eventId=event_id)["event"]
    assert control["eventId"] == event_id and control["sessionId"] == session, (
        f"GetEvent on the live space returned session {control['sessionId']!r}"
    )
    deadline = time.monotonic() + _budget(ctx)
    while True:
        live = osm.list_events(spaceId=space_id, actorId=actor, sessionId=session)["events"]
        if live or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [e["eventId"] for e in live] == [event_id], (
        f"ListEvents on the live space returned {len(live)} events, not the one written"
    )

    assert osm.delete_space(spaceId=space_id)["status"] == "DELETING", "DeleteSpace did not answer DELETING"
    _until_not_found(ctx, osm, space_id)

    missing = (
        "ResourceNotFoundException",
        "Space not found: it does not exist, or its collection is not provisioned yet.",
    )
    got = _refusal(lambda: osm.get_event(spaceId=space_id, eventId=event_id))
    assert got == missing, f"GetEvent on the deleted space answered {got!r}, expected {missing!r}"

    got = _refusal(lambda: osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session, infer=False,
        payload=_turns("Is the space still there?"),
    ))
    assert got == missing, f"CreateEvent on the deleted space answered {got!r}, expected {missing!r}"

    got = _refusal(lambda: osm.list_events(spaceId=space_id, actorId=actor, sessionId=session))
    assert got == missing, f"ListEvents on the deleted space answered {got!r}, expected {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
