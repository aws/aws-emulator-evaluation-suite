"""lookup-events-next-token-pages-own-events-without-repeat-or-loss."""

from __future__ import annotations

import json
import math
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "lookup-events-next-token-pages-own-events-without-repeat-or-loss"
GROUP = "lookup-events"
SERVICES = ["cloudtrail"]

_MARKERS = 5
_PAGE = 2
_MAX_PAGES = 30
# LookupEvents indexes a new management event in a few minutes; the wait stops at whichever
# comes first, this cap or the runner's remaining time.
_INDEX_CAP_S = 240.0
_BY_NAME = [{"AttributeKey": "EventName", "AttributeValue": "DescribeTrails"}]


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _named(event: dict) -> list:
    """The trail names one DescribeTrails event asked for."""
    params = json.loads(event["CloudTrailEvent"]).get("requestParameters") or {}
    return list(params.get("trailNameList") or [])


def _walk(ct, window: dict, page_size: int) -> tuple[list, list[int]]:
    """Every event of the window, following NextToken until a page carries none."""
    events: list = []
    sizes: list[int] = []
    token = None
    for _ in range(_MAX_PAGES):
        kwargs = dict(window, LookupAttributes=_BY_NAME, MaxResults=page_size)
        if token is not None:
            kwargs["NextToken"] = token
        page = ct.lookup_events(**kwargs)
        events.extend(page["Events"])
        sizes.append(len(page["Events"]))
        token = page.get("NextToken")
        if token is None:
            return events, sizes
    raise AssertionError(f"LookupEvents still returned a NextToken after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging LookupEvents two events at a time, over a window that ends just after this run's own
    events, fills every page but the last and follows NextToken to a last page with none. The walk
    is newest first, holds each of this run's events once, and matches a walk in pages of 50.
    """
    ct = ctx.client("cloudtrail")
    stem = ctx.unique_name("ctpage").lower()
    markers = [f"{stem}-{i}" for i in range(_MARKERS)]

    start = datetime.now(timezone.utc) - timedelta(minutes=1)
    for name in markers:
        answer = ct.describe_trails(trailNameList=[name])
        assert answer["trailList"] == [], (
            f"DescribeTrails for a trail that does not exist listed {answer['trailList']!r}"
        )
    window = {"StartTime": start, "EndTime": datetime.now(timezone.utc) + timedelta(seconds=1)}

    deadline = time.monotonic() + _wait_budget(ctx, _INDEX_CAP_S)
    seen: set = set()
    while True:
        page = ct.lookup_events(**window, LookupAttributes=_BY_NAME, MaxResults=50)
        seen = {n for e in page["Events"] for n in _named(e)} & set(markers)
        if seen == set(markers) or time.monotonic() > deadline:
            break
        # poll-interval: LookupEvents allows two requests per second per account and Region.
        time.sleep(5)
    assert seen == set(markers), (
        f"LookupEvents indexed {len(seen)} of this run's {_MARKERS} DescribeTrails events "
        f"before the wait ended"
    )

    # Another caller's event timed inside the window can still be indexed between the two walks;
    # walk the pair again, at most three times, until they agree.
    for _ in range(3):
        small, sizes = _walk(ct, window, _PAGE)
        large, _ = _walk(ct, window, 50)
        large_ids = {e["EventId"] for e in large}
        if {e["EventId"] for e in small} == large_ids:
            break
    assert {e["EventId"] for e in small} == large_ids, (
        f"pages of {_PAGE} and pages of 50 still disagreed after three walks of each: "
        f"{len({e['EventId'] for e in small} - large_ids)} only in the small walk, "
        f"{len(large_ids - {e['EventId'] for e in small})} only in the large one"
    )

    ids = [e["EventId"] for e in small]
    assert len(ids) == len(set(ids)), (
        f"{len(ids) - len(set(ids))} EventId(s) repeated across pages of {_PAGE}"
    )
    assert sizes[:-1] == [_PAGE] * (len(sizes) - 1) and 1 <= sizes[-1] <= _PAGE, (
        f"pages of MaxResults {_PAGE} held {sizes!r}: every page but a non-empty last one is full"
    )
    assert len(sizes) == math.ceil(len(ids) / _PAGE), (
        f"{len(ids)} events paged by {_PAGE} came back in {len(sizes)} page(s), expected "
        f"{math.ceil(len(ids) / _PAGE)}: {sizes!r}"
    )
    mine = [n for e in small for n in _named(e) if n in markers]
    assert sorted(mine) == sorted(markers), (
        f"the paged walk returned this run's events {sorted(mine)!r}, expected each of "
        f"{sorted(markers)!r} once"
    )
    times = [e["EventTime"] for e in small]
    assert times == sorted(times, reverse=True), "the paged events are not newest first"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
