"""space-session-events-round-trip-in-time-order."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "space-session-events-round-trip-in-time-order"
GROUP = "space-events"
SERVICES = ["opensearchmemory"]


def _wait_budget(ctx, floor_s: float = 60.0, cap_s: float = 240.0) -> float:
    """Seconds a wait may take: what the runner leaves, never below a floor."""
    left = ctx.time_left()
    return min(cap_s, max(floor_s, (left or cap_s) - 30.0))


def _space_or_none(osm, space_id: str):
    """GetSpace's answer, or None once the space is not found."""
    try:
        return osm.get_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await_active(ctx, osm, space_id: str) -> dict:
    """Poll GetSpace until ACTIVE; a just-created space may read as not found briefly."""
    deadline = time.monotonic() + _wait_budget(ctx)
    last = None
    while True:
        last = _space_or_none(osm, space_id)
        if last is not None and last["status"] == "ACTIVE":
            return last
        if last is not None and last["status"] == "FAILED":
            raise AssertionError(f"space provisioning ended FAILED: {last.get('statusReason')!r}")
        if time.monotonic() > deadline:
            state = None if last is None else last["status"]
            raise AssertionError(f"space never became ACTIVE; last status {state!r}")
        time.sleep(2)


def _await_gone(ctx, osm, space_id: str) -> None:
    """Poll GetSpace until the deleted space is not found."""
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        got = _space_or_none(osm, space_id)
        if got is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted space still reads as {got['status']!r}")
        time.sleep(2)


def _delete_space(ctx, osm, space_id: str) -> None:
    """Delete the space once it can be deleted, and wait until it is gone."""
    deadline = time.monotonic() + _wait_budget(ctx, floor_s=30.0)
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
    _await_gone(ctx, osm, space_id)


def _listed_space_ids(osm) -> dict:
    """Every space ListSpaces returns, by id."""
    found = {}
    for page in osm.get_paginator("list_spaces").paginate():
        for item in page["spaces"]:
            found[item["spaceId"]] = item
    return found


def _session_event_ids(osm, space_id, actor, session, order) -> list:
    """The session's event ids as ListEvents orders them."""
    ids, token = [], None
    for _ in range(20):
        kwargs = {"spaceId": space_id, "actorId": actor, "sessionId": session, "sortOrder": order}
        if token:
            kwargs["nextToken"] = token
        page = osm.list_events(**kwargs)
        ids.extend(e["eventId"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListEvents kept returning a nextToken after 20 pages")


def _conversation(turns):
    return {"conversational": {"unified": {"source": {"object": {
        "messages": [{"role": role, "content": {"text": text}} for role, text in turns]
    }}}}}


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A space without strategies stores each conversation event as sent and lists a session's
    events in timestamp order both ways; the space is listed while it exists and gone once deleted.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-events.html
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-behav-osm-")

    created = osm.create_space(
        name=name, eventExpiryDays=7, tags=[{"key": "sim2real", "value": CHECK}]
    )
    space_id = created["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _delete_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace spaceId of length {len(space_id)} is not sp- and 12 lowercase hex characters"
    )
    assert created["name"] == name, f"CreateSpace echoed name {created['name']!r}, sent {name!r}"
    assert created["status"] in ("CREATING", "ACTIVE"), (
        f"CreateSpace answered status {created['status']!r}"
    )

    space = _await_active(ctx, osm, space_id)
    assert space["arn"] == f"arn:aws:osm:{ctx.region}:{ctx.account}:space/{space_id}", (
        f"GetSpace arn has shape {space['arn'].split(':')[:3]!r}, not this account's space ARN"
    )
    assert space["eventExpiryDays"] == 7, (
        f"GetSpace eventExpiryDays was {space.get('eventExpiryDays')!r}, expected 7"
    )
    assert space["memoryStrategies"] == [], (
        f"a space created without strategies reads back {space['memoryStrategies']!r}"
    )

    listed = _listed_space_ids(osm)
    assert space_id in listed, f"ListSpaces did not return the new space among {len(listed)} spaces"
    assert listed[space_id]["name"] == name and listed[space_id]["status"] == "ACTIVE", (
        f"ListSpaces entry is {listed[space_id]['name']!r}/{listed[space_id]['status']!r}"
    )

    actor = "actor-" + space_id[3:]
    session = "session-" + space_id[3:]
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
    first_turns = [("USER", "Which plan includes weekend support?"),
                   ("ASSISTANT", "The Business plan includes weekend support.")]
    second_turns = [("USER", "Please move my account to the Business plan.")]

    # The later event is written first, so time order differs from write order.
    later = osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session, infer=False,
        eventTimestamp=base + timedelta(minutes=2), payload=_conversation(second_turns),
    )["event"]
    earlier = osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session, infer=False,
        eventTimestamp=base, metadata={"channel": "web"}, payload=_conversation(first_turns),
    )["event"]
    for ev in (earlier, later):
        assert isinstance(ev["eventId"], str) and 1 <= len(ev["eventId"]) <= 128, (
            f"CreateEvent eventId is {type(ev['eventId']).__name__}, not a 1-128 character string"
        )
        assert (ev["spaceId"], ev["actorId"], ev["sessionId"]) == (space_id, actor, session), (
            f"CreateEvent echoed space/actor/session {ev['spaceId']!r}/{ev['actorId']!r}/"
            f"{ev['sessionId']!r}"
        )
    assert earlier["eventId"] != later["eventId"], "two events were given the same eventId"

    got = osm.get_event(spaceId=space_id, eventId=earlier["eventId"])["event"]
    sent = _conversation(first_turns)["conversational"]["unified"]["source"]["object"]["messages"]
    stored = got["payload"]["conversational"]["unified"]["source"]["object"]["messages"]
    assert stored == sent, f"GetEvent returned turns {stored!r}, sent {sent!r}"
    assert got.get("metadata") == {"channel": "web"}, f"GetEvent metadata was {got.get('metadata')!r}"
    assert got["eventTimestamp"] == base, (
        f"GetEvent eventTimestamp was {got['eventTimestamp']!r}, sent {base!r}"
    )

    want_asc = [earlier["eventId"], later["eventId"]]
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        asc = _session_event_ids(osm, space_id, actor, session, "ASC")
        if sorted(asc) == sorted(want_asc) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert asc == want_asc, f"ListEvents ASC returned {len(asc)} events, not [earlier, later]"
    desc = _session_event_ids(osm, space_id, actor, session, "DESC")
    assert desc == want_asc[::-1], f"ListEvents DESC returned {len(desc)} events, not [later, earlier]"

    deleting = osm.delete_space(spaceId=space_id)
    assert (deleting["spaceId"], deleting["status"]) == (space_id, "DELETING"), (
        f"DeleteSpace answered status {deleting['status']!r} for "
        f"{'this' if deleting['spaceId'] == space_id else 'another'} space"
    )
    _await_gone(ctx, osm, space_id)
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        if space_id not in _listed_space_ids(osm):
            break
        if time.monotonic() > deadline:
            raise AssertionError("ListSpaces still returns the space after GetSpace stopped finding it")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
