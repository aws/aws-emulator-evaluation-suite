"""search-events-session-ids-scope-results-to-named-sessions."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-events-session-ids-scope-results-to-named-sessions"
GROUP = "event-search"
SERVICES = ["opensearchmemory"]

_ACTOR = "gardener-4"
_OTHER_ACTOR = "gardener-5"
_TERM = "tomatoes"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchEvents returns only events of the actor in actorId and, when sessionIds is given, of
    those sessions: each session alone, both together, the actor's whole history without it.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-search.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-evsess-"),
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

    def write(actor: str, session: str, text: str) -> str:
        event = osm.create_event(
            spaceId=space_id, actorId=actor, sessionId=session, infer=False,
            payload={"conversational": {"unified": {"source": {"object": {"messages": [
                {"role": "USER", "content": {"text": text}},
            ]}}}}},
        )["event"]
        assert (event["actorId"], event["sessionId"]) == (actor, session), (
            f"CreateEvent stored actor/session {(event['actorId'], event['sessionId'])!r}"
        )
        assert re.fullmatch(r"[!-~]{1,128}", event["eventId"]), (
            f"CreateEvent returned an eventId of length {len(event['eventId'])}, not 1-128 visible characters"
        )
        return event["eventId"]

    spring = write(_ACTOR, "spring-beds", f"When do I plant out the {_TERM}?")
    autumn = write(_ACTOR, "autumn-beds", f"How do I ripen green {_TERM} indoors?")
    neighbour = write(_OTHER_ACTOR, "spring-beds", f"Which {_TERM} resist blight?")
    assert len({spring, autumn, neighbour}) == 3, "CreateEvent returned a repeated event id"

    def hits(actor: str, sessions: list | None) -> list:
        req = {"spaceId": space_id, "actorId": actor, "query": {"match": {"text": _TERM}},
               "maxResults": 20}
        if sessions is not None:
            req["sessionIds"] = sessions
        return sorted({h["eventId"] for h in osm.search_events(**req)["events"]})

    # Events are indexed asynchronously; each scope is polled until it holds its expected events.
    cases = [
        (_ACTOR, None, sorted([spring, autumn])),
        (_ACTOR, ["spring-beds"], [spring]),
        (_ACTOR, ["autumn-beds"], [autumn]),
        (_ACTOR, ["spring-beds", "autumn-beds"], sorted([spring, autumn])),
        (_OTHER_ACTOR, ["spring-beds"], [neighbour]),
    ]
    for actor, sessions, want in cases:
        end = time.monotonic() + _budget(ctx, 300.0)
        while (got := hits(actor, sessions)) != want:
            if time.monotonic() > end:
                raise AssertionError(
                    f"actor {actor!r} sessions {sessions!r}: expected {len(want)} event(s) of the"
                    f" scope, got {got!r} (own ids {sorted([spring, autumn, neighbour])!r})"
                )
            time.sleep(2)

    unused = hits(_ACTOR, ["winter-beds"])
    assert unused == [], f"a session the actor never wrote to returned {unused!r}"
    cross = hits(_OTHER_ACTOR, ["autumn-beds"])
    assert cross == [], f"another actor's session returned {cross!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
