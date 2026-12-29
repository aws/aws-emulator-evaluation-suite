"""search-events-event-ids-terms-over-ten-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-events-event-ids-terms-over-ten-rejected"
GROUP = "event-search"
SERVICES = ["opensearchmemory"]

_ACTOR = "baker-12"
_SESSION = "sourdough-notes"
_TERM = "starter"
_IDS_LIMIT = 10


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
    """A SearchEvents terms filter on event_ids takes at most 10 IDs: with 10 it returns the listed
    event that matches, with 11 it is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-search.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-evids-"),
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

    def write(text: str) -> str:
        event_id = osm.create_event(
            spaceId=space_id, actorId=_ACTOR, sessionId=_SESSION, infer=False,
            payload={"conversational": {"unified": {"source": {"object": {"messages": [
                {"role": "USER", "content": {"text": text}},
            ]}}}}},
        )["event"]["eventId"]
        assert re.fullmatch(r"[!-~]{1,128}", event_id), (
            f"CreateEvent returned an eventId of length {len(event_id)}, not 1-128 visible characters"
        )
        return event_id

    listed_id = write(f"How often should I feed my rye {_TERM}?")
    other_id = write(f"My wheat {_TERM} smells of acetone.")
    assert listed_id != other_id, "two CreateEvent calls returned the same event id"

    def hits(query: dict) -> list:
        page = osm.search_events(spaceId=space_id, actorId=_ACTOR, sessionIds=[_SESSION],
                                 query=query, maxResults=10)
        return sorted({h["eventId"] for h in page["events"]})

    def by_ids(ids: list) -> dict:
        return {"bool": {"must": [{"match": {"text": _TERM}}],
                         "filter": [{"terms": {"event_ids": ids}}]}}

    # Events are indexed asynchronously; the unfiltered search is polled until it finds both.
    end = time.monotonic() + _budget(ctx, 300.0)
    both = sorted([listed_id, other_id])
    while (found := hits({"match": {"text": _TERM}})) != both:
        if time.monotonic() > end:
            raise AssertionError(f"the events never both became searchable; got {found!r}")
        time.sleep(2)

    fillers = [f"unwritten-event-{n}" for n in range(1, _IDS_LIMIT + 1)]
    at_limit = [listed_id] + fillers[: _IDS_LIMIT - 1]
    end = time.monotonic() + _budget(ctx, 300.0)
    while (kept := hits(by_ids(at_limit))) != [listed_id]:
        if time.monotonic() > end:
            raise AssertionError(f"a terms filter on {_IDS_LIMIT} event ids returned {kept!r}")
        time.sleep(2)

    over = [listed_id] + fillers
    body = _refused(lambda: osm.search_events(
        spaceId=space_id, actorId=_ACTOR, sessionIds=[_SESSION], query=by_ids(over), maxResults=10,
    ))
    got = (body["Error"]["Code"], body.get("reason"),
           body["ResponseMetadata"]["HTTPStatusCode"], body["Error"]["Message"])
    message = f"terms list has {len(over)} values; at most {_IDS_LIMIT} are allowed."
    assert got == ("ValidationException", "queryBodyTooLarge", 400, message), (
        f"a terms filter on {len(over)} event ids was refused as {got!r}"
    )

    again = hits(by_ids(at_limit))
    assert again == [listed_id], f"after the refusal the 10-id filter returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
