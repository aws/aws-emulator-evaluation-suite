"""delete-event-for-another-actor-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-event-for-another-actor-rejected'
GROUP = 'ownership-scope'
SERVICES = ['opensearchmemory']

_OWNER = "traveller-31"
_STRANGER = "traveller-32"
_SESSION = "trip-planning-1"
_WORD = "quokka"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _until(read, done, what: str, ctx, cap_s: float = 240.0):
    """Re-read until ``done(value)``, backing off from 1 s, within the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _masked(refusal: tuple[str, str], space_id: str, event_id: str) -> tuple[str, str]:
    """The refusal with the space and event ids in its message replaced by fixed markers."""
    code, message = refusal
    return code, message.replace(space_id, "<space-id>").replace(event_id, "<event-id>")


def _delete_space(osm, space_id: str) -> None:
    try:
        osm.delete_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _search_ids(osm, space_id: str) -> set:
    found = osm.search_events(
        spaceId=space_id, actorId=_OWNER, sessionIds=[_SESSION],
        query={"match": {"text": _WORD}}, maxResults=10,
    )
    return {hit["eventId"] for hit in found["events"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteEvent naming an actor other than the event's owner is refused as not found and
    leaves the event readable and searchable; the owner's delete removes it from both reads.
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-behav-osm-")

    created = osm.create_space(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    space_id = created["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _delete_space(osm, sid))
    assert len(space_id) == 15 and space_id.startswith("sp-"), (
        f"CreateSpace returned a space id of an unexpected shape: {space_id!r}"
    )
    space = _until(
        lambda: osm.get_space(spaceId=space_id),
        lambda s: s["status"] in ("ACTIVE", "FAILED"),
        "the new space reaching ACTIVE", ctx,
    )
    assert space["status"] == "ACTIVE", f"the space settled in {space['status']!r}, not 'ACTIVE'"

    event = osm.create_event(
        spaceId=space_id, actorId=_OWNER, sessionId=_SESSION, infer=False,
        payload={"conversational": {"unified": {"source": {"object": {"messages": [
            {"role": "USER", "content": {"text": f"Where can I see a {_WORD} in the wild?"}},
            {"role": "ASSISTANT", "content": {"text": f"A {_WORD} lives on small islands."}},
        ]}}}}},
    )["event"]
    event_id = event["eventId"]
    assert event_id and len(event_id) <= 128, f"CreateEvent returned an event id {event_id!r}"
    assert event["actorId"] == _OWNER, f"the stored event's actor is {event['actorId']!r}"

    hits = _until(
        lambda: _search_ids(osm, space_id), lambda ids: event_id in ids,
        "SearchEvents returning the new event", ctx,
    )
    assert hits == {event_id}, f"SearchEvents for the owner returned {sorted(hits)!r}"

    missing = ("ResourceNotFoundException", "Event not found: spaceId=<space-id>, eventId=<event-id>")
    got = _masked(
        _refusal(lambda: osm.delete_event(spaceId=space_id, eventId=event_id, actorId=_STRANGER)),
        space_id, event_id,
    )
    assert got == missing, (
        f"DeleteEvent for another actor answered {got!r}"
    )

    kept = osm.get_event(spaceId=space_id, eventId=event_id, actorId=_OWNER)["event"]
    assert kept["eventId"] == event_id and kept["sessionId"] == _SESSION, (
        f"after the refused delete GetEvent returned {kept!r}"
    )
    assert _search_ids(osm, space_id) == {event_id}, (
        "after the refused delete SearchEvents no longer returns the event"
    )

    gone = osm.delete_event(spaceId=space_id, eventId=event_id, actorId=_OWNER)
    assert gone["eventId"] == event_id, f"the owner's DeleteEvent answered {gone!r}"

    after = _masked(_refusal(lambda: osm.get_event(spaceId=space_id, eventId=event_id)), space_id, event_id)
    assert after == missing, (
        f"GetEvent after the owner's delete answered {after!r}"
    )
    left = _until(
        lambda: _search_ids(osm, space_id), lambda ids: event_id not in ids,
        "SearchEvents dropping the deleted event", ctx,
    )
    assert left == set(), f"SearchEvents still returns {sorted(left)!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
