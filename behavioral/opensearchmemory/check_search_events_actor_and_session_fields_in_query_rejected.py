"""search-events-actor-and-session-fields-in-query-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-events-actor-and-session-fields-in-query-rejected"
GROUP = "event-search"
SERVICES = ["opensearchmemory"]

_ACTOR = "angler-7"
_SESSION = "harbour-chat-3"
_TERM = "lighthouse"


def _budget(ctx, cap_s: float, reserve_s: float = 60.0) -> float:
    """``cap_s`` or less, so ``reserve_s`` of the runner's time stays for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - reserve_s))


def _space_or_none(osm, space_id: str):
    try:
        return osm.get_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_space(ctx, osm, space_id: str) -> None:
    """Delete the space once it accepts the delete, then read until it is gone."""
    end = time.monotonic() + _budget(ctx, 240.0, reserve_s=5.0)
    pause = 1.0
    for attempt in range(10):
        try:
            osm.delete_space(spaceId=space_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9 or time.monotonic() > end:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    while _space_or_none(osm, space_id) is not None:
        if time.monotonic() > end:
            raise AssertionError("the space was still readable after DeleteSpace was accepted")
        time.sleep(2)


def _refused(fn) -> dict:
    """The error response ``fn`` is refused with; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the search was expected to be refused, but it answered {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchEvents refuses a query filter on system_metadata.actor_id or system_metadata.session_id
    with ValidationException nonFilterableField, while a metadata filter in the same bool query and
    the actorId and sessionIds parameters scope the search to the event.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-search.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-evq-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace returned a space id of length {len(space_id)}, not sp- and 12 hex digits"
    )

    end = time.monotonic() + _budget(ctx, 300.0)
    while (status := (_space_or_none(osm, space_id) or {}).get("status")) != "ACTIVE":
        if status == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"the new space did not become ACTIVE; it reads {status!r}")
        time.sleep(2)

    event = osm.create_event(
        spaceId=space_id, actorId=_ACTOR, sessionId=_SESSION, infer=False,
        metadata={"topic": "coast"},
        payload={"conversational": {"unified": {"source": {"object": {"messages": [
            {"role": "USER", "content": {"text": f"Is the old {_TERM} on the point still lit?"}},
            {"role": "ASSISTANT", "content": {"text": f"Yes, the {_TERM} flashes every ten seconds."}},
        ]}}}}},
    )["event"]
    event_id = event["eventId"]
    assert re.fullmatch(r"[!-~]{1,128}", event_id) and event_id not in (space_id, _SESSION), (
        f"CreateEvent returned an eventId of length {len(event_id)}, not 1-128 visible characters "
        "apart from its space and session ids"
    )
    assert (event["actorId"], event["sessionId"]) == (_ACTOR, _SESSION), (
        f"CreateEvent stored actor/session {(event['actorId'], event['sessionId'])!r}"
    )

    def bool_query(*filters: dict) -> dict:
        body = {"must": [{"match": {"text": _TERM}}]}
        if filters:
            body["filter"] = list(filters)
        return {"bool": body}

    def hits(query: dict, actor: str = _ACTOR, session: str = _SESSION) -> list:
        page = osm.search_events(spaceId=space_id, actorId=actor, sessionIds=[session],
                                 query=query, maxResults=10)
        return sorted({h["eventId"] for h in page["events"]})

    # Events are indexed asynchronously; the unfiltered search is polled until it finds the event.
    plain = bool_query()
    end = time.monotonic() + _budget(ctx, 300.0)
    while (found := hits(plain)) != [event_id]:
        if time.monotonic() > end:
            raise AssertionError(f"the event never became searchable; the search returned {found!r}")
        time.sleep(2)

    # Once searchable, the top-level parameters scope the search: another actor or another session
    # finds nothing.
    other_actor = hits(plain, actor="angler-8")
    assert other_actor == [], f"a search as another actor returned {other_actor!r}"
    other_session = hits(plain, session="harbour-chat-4")
    assert other_session == [], f"a search of another session returned {other_session!r}"

    # The same bool filter shape on a metadata key is accepted and, once the event's metadata is
    # indexed, honoured.
    by_topic = bool_query({"term": {"metadata.topic": "coast"}})
    end = time.monotonic() + _budget(ctx, 300.0)
    while (kept := hits(by_topic)) != [event_id]:
        if time.monotonic() > end:
            raise AssertionError(f"a filter on the event's own metadata returned {kept!r}")
        time.sleep(2)
    other_topic = hits(bool_query({"term": {"metadata.topic": "inland"}}))
    assert other_topic == [], f"a filter on a metadata value no event has returned {other_topic!r}"

    for field, value in (("system_metadata.actor_id", _ACTOR),
                         ("system_metadata.session_id", _SESSION)):
        body = _refused(lambda f=field, v=value: osm.search_events(
            spaceId=space_id, actorId=_ACTOR, sessionIds=[_SESSION],
            query=bool_query({"term": {f: v}}), maxResults=10,
        ))
        got = (body["Error"]["Code"], body.get("reason"),
               body["ResponseMetadata"]["HTTPStatusCode"], body["Error"]["Message"])
        message = (f"Field '{field}' cannot be referenced from within query or sort; scope by"
                   " actor or session with the top-level actorId / sessionIds parameters instead.")
        assert got == ("ValidationException", "nonFilterableField", 400, message), (
            f"a filter on {field} was refused as {got!r}"
        )

    again = hits(plain)
    assert again == [event_id], f"after the refusals the unfiltered search returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
