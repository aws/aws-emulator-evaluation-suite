"""create-event-client-token-replay-returns-same-event."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-event-client-token-replay-returns-same-event'
GROUP = 'events'
SERVICES = ['opensearchmemory']

_ACTIVE_WAIT_S = 900


def _span(ctx, want: float) -> float:
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - 30.0))


def _error_of(fn) -> tuple[str, str]:
    """``(code, message)`` from the refusal ``fn`` raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _ready(ctx, osm, space_id: str) -> None:
    deadline = time.monotonic() + _span(ctx, _ACTIVE_WAIT_S)
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"space never reached ACTIVE, last seen {status!r}")
        time.sleep(2)


def _delete_space(ctx, osm, space_id: str):
    """Cleanup for the space: delete once it is settled and wait until it reads as not found."""

    def undo() -> None:
        deadline = time.monotonic() + _span(ctx, 600)
        try:
            while osm.get_space(spaceId=space_id)["status"] in ("CREATING", "UPDATING"):
                if time.monotonic() > deadline:
                    raise AssertionError("space never settled, so it could not be deleted")
                time.sleep(2)
            osm.delete_space(spaceId=space_id)
            while True:
                osm.get_space(spaceId=space_id)
                if time.monotonic() > deadline:
                    raise AssertionError("deleted space is still readable")
                time.sleep(2)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _said(text: str) -> dict:
    return {"conversational": {"unified": {"source": {"object": {
        "messages": [{"role": "USER", "content": {"text": text}}]}}}}}


def _event_ids(osm, space_id: str, actor: str, session: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"spaceId": space_id, "actorId": actor, "sessionId": session}
    while True:
        page = osm.list_events(**kwargs)
        ids += [e["eventId"] for e in page["events"]]
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _converged(ctx, osm, space_id, actor, session, want: set[str]) -> list[str]:
    """ListEvents for the session, polled until it holds every id in ``want``."""
    deadline = time.monotonic() + _span(ctx, 120)
    while True:
        ids = _event_ids(osm, space_id, actor, session)
        if want <= set(ids) or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateEvent repeated with its client token and session returns the same event and stores one;
    the token reused with other content is a ConflictException, and a fresh token stores a second.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/MemoryAPIReference/API_CreateEvent.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-evt-"),
        memoryStrategies=[],
        tags=[{"key": "sim2real", "value": CHECK}],
        clientToken=str(uuid.uuid4()),
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(_delete_space(ctx, osm, space_id))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), f"spaceId shape {space_id!r}"
    _ready(ctx, osm, space_id)

    actor = f"actor-{uuid.uuid4().hex[:12]}"
    session = f"session-{uuid.uuid4().hex[:12]}"
    token = str(uuid.uuid4())

    def submit(text: str, tok: str) -> dict:
        return osm.create_event(
            spaceId=space_id, actorId=actor, sessionId=session,
            payload=_said(text), clientToken=tok, infer=False,
        )["event"]

    first = submit("My order number ends in 4417.", token)
    event_id = first["eventId"]
    assert isinstance(event_id, str) and 0 < len(event_id) <= 128, f"eventId shape {event_id!r}"
    assert (first["actorId"], first["sessionId"]) == (actor, session), (
        f"event filed under {first['actorId']!r}/{first['sessionId']!r}"
    )

    again = submit("My order number ends in 4417.", token)
    assert again["eventId"] == event_id, f"the replay minted a new event {again['eventId']!r}"
    assert again["sessionId"] == session, f"the replay moved sessions: {again['sessionId']!r}"

    stored = _converged(ctx, osm, space_id, actor, session, {event_id})
    assert stored == [event_id], f"after the replay the session holds {len(stored)} event(s): {stored!r}"

    got = _error_of(lambda: submit("Actually it ends in 9902.", token))
    assert got == (
        "ConflictException",
        "clientToken reused with different request content",
    ), f"token reused with another payload: {got!r}"

    second = submit("Actually it ends in 9902.", str(uuid.uuid4()))
    assert second["eventId"] != event_id, "a fresh token returned the first event"
    # Once the later fresh-token event is visible, the refused request's absence is settled.
    both = _converged(ctx, osm, space_id, actor, session, {event_id, second["eventId"]})
    assert sorted(both) == sorted([event_id, second["eventId"]]), f"session events: {both!r}"

    kept = osm.get_event(spaceId=space_id, eventId=event_id, actorId=actor, sessionId=session)
    text = kept["event"]["payload"]["conversational"]["unified"]["source"]["object"]["messages"][0]
    assert text["content"]["text"] == "My order number ends in 4417.", (
        f"the first event's payload changed to {text['content']['text']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
