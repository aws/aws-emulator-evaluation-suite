"""list-internet-events-pages-without-repeats."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "list-internet-events-pages-without-repeats"
GROUP = "internet-events"
SERVICES = ["internetmonitor"]

# The model's largest InternetEventMaxResults bounds every page.
PAGE_CAP = 100
EVENT_ID = re.compile(r"[a-zA-Z0-9-]{1,255}")


def _walk(im, window, deadline):
    """Every page of ListInternetEvents for ``window`` in order, following NextToken to its end."""
    pages = []
    followed = set()
    token = None
    while True:
        args = dict(window)
        if token:
            args["NextToken"] = token
        page = im.list_internet_events(**args)
        events = page["InternetEvents"]
        assert len(events) <= PAGE_CAP, f"page {len(pages) + 1} held {len(events)} events"
        for event in events:
            assert EVENT_ID.fullmatch(event["EventId"]), (
                f"page {len(pages) + 1} listed an EventId of {len(event['EventId'])} characters "
                f"outside the documented pattern"
            )
        pages.append(events)
        token = page.get("NextToken")
        if not token:
            return pages
        assert events, f"page {len(pages)} was empty but carried a NextToken"
        assert token not in followed, f"page {len(pages)} handed back a NextToken already followed"
        followed.add(token)
        assert time.monotonic() < deadline, f"paging outran its time after {len(pages)} pages"


@tags("axis:happy-path", "cap:c4", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListInternetEvents pages one closed past UTC day of RESOLVED events by NextToken, at most
    100 per page, until a page has none: every event is RESOLVED and started in the window, no
    page before the last is empty, no event is on two pages and a second walk still lists each.

    Reference: https://docs.aws.amazon.com/internet-monitor/latest/api/API_ListInternetEvents.html
    """
    im = ctx.client("internetmonitor")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(left - 60.0, 30.0)
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=2)
    end = start + timedelta(days=1) - timedelta(seconds=1)
    window = {"StartTime": start, "EndTime": end, "EventStatus": "RESOLVED"}

    first = _walk(im, window, deadline)
    flat = [e for p in first for e in p]
    assert flat, f"no RESOLVED internet event started between {start} and {end}"
    for event in flat:
        assert event["EventStatus"] == "RESOLVED", (
            f"a RESOLVED-filtered page listed an event with status {event['EventStatus']!r}"
        )
        assert start <= event["StartedAt"] <= end, (
            f"an event that started at {event['StartedAt']} was listed for {start}..{end}"
        )
    ids = [e["EventId"] for e in flat]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    assert not repeated, f"{len(repeated)} of {len(ids)} paged event(s) appeared twice"

    # A resolved event that started in a past window stays listed; a late addition is allowed.
    second = {e["EventId"] for p in _walk(im, window, deadline) for e in p}
    lost = set(ids) - second
    assert not lost, f"{len(lost)} of {len(ids)} event(s) the first walk paged were missing on the second"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
