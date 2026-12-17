"""delete-event-by-another-actor-rejected-keeps-event-searchable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-event-by-another-actor-rejected-keeps-event-searchable"
GROUP = "events"
SERVICES = ["opensearchmemory"]

_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")
_EVENT_ID = re.compile(r"^ev-[a-z0-9]{12}$")
_NOT_FOUND = "ResourceNotFoundException"
_EVENT_NOT_FOUND = "Event not found: spaceId=<space>, eventId=<event>"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _masked(message: str, space_id: str, event_id: str) -> str:
    """The message as a template, with this run's space and event ids masked."""
    return message.replace(space_id, "<space>").replace(event_id, "<event>")


def _until(read, what: str, budget_s: float):
    """Poll ``read()`` until it returns something truthy, reading first; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _turns(*texts: str) -> dict:
    roles = ("USER", "ASSISTANT")
    messages = [{"role": roles[i % 2], "content": {"text": t}} for i, t in enumerate(texts)]
    return {"conversational": {"unified": {"source": {"object": {"messages": messages}}}}}


def _hits(osm, space_id: str, actor: str, session: str, word: str) -> set[str]:
    found: set[str] = set()
    kwargs = {
        "spaceId": space_id,
        "actorId": actor,
        "sessionIds": [session],
        "query": {"match": {"text": word}},
        "maxResults": 100,
    }
    while True:
        page = osm.search_events(**kwargs)
        found |= {e["eventId"] for e in page["events"]}
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteEvent naming another actor is refused as not found and the event stays readable and
    searchable; the owner's delete then removes it from GetEvent and SearchEvents, not its twin.
    """
    osm = ctx.client("opensearchmemory")
    space_name = ctx.unique_name("sim2real-behav-osm-")
    actor = ctx.unique_name("sim2real-actor-")
    stranger = ctx.unique_name("sim2real-stranger-")
    session = ctx.unique_name("sim2real-session-")

    created = osm.create_space(name=space_name, tags=[{"key": "sim2real", "value": CHECK}])
    space_id = created["spaceId"]
    ctx.on_cleanup(_teardown(lambda sid=space_id: osm.delete_space(spaceId=sid), _NOT_FOUND))
    assert _SPACE_ID.match(space_id), f"CreateSpace returned spaceId {space_id!r}, not sp-<12 hex>"

    status = _until(
        lambda: (s := osm.get_space(spaceId=space_id)["status"]) in ("ACTIVE", "FAILED") and s,
        "space reaching ACTIVE",
        300,
    )
    assert status == "ACTIVE", f"space {space_id} settled in {status!r}, not ACTIVE"

    target = osm.create_event(
        spaceId=space_id,
        actorId=actor,
        sessionId=session,
        infer=False,
        payload=_turns("When does the kayak rental close?", "The kayak rental closes at dusk."),
    )["event"]
    target_id = target["eventId"]
    ctx.on_cleanup(_teardown(lambda eid=target_id: osm.delete_event(spaceId=space_id, eventId=eid),
                             _NOT_FOUND))
    assert _EVENT_ID.match(target_id), f"CreateEvent returned eventId {target_id!r}"

    twin = osm.create_event(
        spaceId=space_id,
        actorId=actor,
        sessionId=session,
        infer=False,
        payload=_turns("How often should the orchid be misted?", "Mist the orchid every morning."),
    )["event"]
    twin_id = twin["eventId"]
    ctx.on_cleanup(_teardown(lambda eid=twin_id: osm.delete_event(spaceId=space_id, eventId=eid),
                             _NOT_FOUND))
    assert _EVENT_ID.match(twin_id), f"CreateEvent returned eventId {twin_id!r}"
    assert (target["actorId"], target["sessionId"]) == (actor, session), (
        f"CreateEvent echoed actor/session {(target['actorId'], target['sessionId'])!r}"
    )

    _until(lambda: target_id in _hits(osm, space_id, actor, session, "kayak"),
           "SearchEvents returning the kayak event", 180)
    _until(lambda: twin_id in _hits(osm, space_id, actor, session, "orchid"),
           "SearchEvents returning the orchid event", 180)

    code, message = _refusal(
        lambda: osm.delete_event(spaceId=space_id, eventId=target_id, actorId=stranger)
    )
    assert code == _NOT_FOUND, f"DeleteEvent naming another actor answered {code!r}: {message!r}"
    assert _masked(message, space_id, target_id) == _EVENT_NOT_FOUND, (
        f"DeleteEvent naming another actor gave message {message!r}"
    )

    kept = osm.get_event(spaceId=space_id, eventId=target_id)["event"]
    texts = [m["content"]["text"]
             for m in kept["payload"]["conversational"]["unified"]["source"]["object"]["messages"]]
    assert texts == ["When does the kayak rental close?", "The kayak rental closes at dusk."], (
        f"after the refused delete GetEvent returned turns {texts!r}"
    )
    assert kept["actorId"] == actor, f"GetEvent returned actorId {kept['actorId']!r}"
    assert target_id in _hits(osm, space_id, actor, session, "kayak"), (
        "after the refused delete SearchEvents no longer returns the kayak event"
    )

    deleted = osm.delete_event(spaceId=space_id, eventId=target_id, actorId=actor)
    assert deleted["eventId"] == target_id, f"DeleteEvent echoed {deleted['eventId']!r}"

    code, message = _refusal(lambda: osm.get_event(spaceId=space_id, eventId=target_id))
    assert code == _NOT_FOUND, f"GetEvent of the deleted event answered {code!r}: {message!r}"
    assert _masked(message, space_id, target_id) == _EVENT_NOT_FOUND, (
        f"GetEvent of the deleted event gave message {message!r}"
    )

    _until(lambda: target_id not in _hits(osm, space_id, actor, session, "kayak"),
           "SearchEvents dropping the deleted kayak event", 180)
    assert twin_id in _hits(osm, space_id, actor, session, "orchid"), (
        "deleting the kayak event also removed the orchid event from SearchEvents"
    )
    survivor = osm.get_event(spaceId=space_id, eventId=twin_id)["event"]
    assert survivor["eventId"] == twin_id, f"GetEvent of the twin returned {survivor['eventId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
