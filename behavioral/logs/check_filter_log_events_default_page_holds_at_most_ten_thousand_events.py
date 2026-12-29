"""filter-log-events-default-page-holds-at-most-ten-thousand-events."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-default-page-holds-at-most-ten-thousand-events"
GROUP = "pagination"
SERVICES = ["logs"]

_PAGE_CAP = 10_000  # the documented default for an omitted limit, and the batch maximum
_TOTAL = _PAGE_CAP + 1
_EVENT_ID = re.compile(r"\d{40,}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _read_all(ctx, logs, group: str, start: int, end: int) -> tuple[list[int], list[dict]]:
    """(per-page event counts, every event) of an unlimited FilterLogEvents, to the last page."""
    sizes: list[int] = []
    events: list[dict] = []
    kwargs = {"logGroupName": group, "startTime": start, "endTime": end}
    while True:
        if (ctx.time_left() or 900.0) < 30.0:
            raise AssertionError(f"ran out of time paging; {len(events)} events over {sizes!r}")
        page = logs.filter_log_events(**kwargs)
        sizes.append(len(page["events"]))
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return sizes, events
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents without a limit returns at most 10,000 events in one page, so 10,001
    events span pages and nextToken leads to every one of them exactly once.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-pagecap-")
    stream = "bulk"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 60_000
    sent = [f"row-{i:05d}" for i in range(_TOTAL)]
    first = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + i // 10, "message": m} for i, m in enumerate(sent[:_PAGE_CAP])],
    )
    last = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + _PAGE_CAP, "message": sent[-1]}],
    )
    for resp in (first, last):
        assert "rejectedLogEventsInfo" not in resp, (
            f"PutLogEvents rejected part of a batch: {resp['rejectedLogEventsInfo']!r}"
        )

    start, end = base, base + _PAGE_CAP + 1
    sizes: list[int] = []
    events: list[dict] = []
    deadline = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 600.0) - 90.0))
    while True:
        sizes, events = _read_all(ctx, logs, group, start, end)
        if len({e["eventId"] for e in events}) >= _TOTAL or time.monotonic() > deadline:
            break
        time.sleep(2.0)

    over = [n for n in sizes if n > _PAGE_CAP]
    assert not over, f"a page without a limit held more than {_PAGE_CAP} events: sizes {sizes!r}"
    assert sum(sizes) >= _TOTAL and len(sizes) >= 2, (
        f"{_TOTAL} events must need at least two pages; got page sizes {sizes!r}"
    )
    ids = [e["eventId"] for e in events]
    bad = [i for i in ids if not (isinstance(i, str) and _EVENT_ID.fullmatch(i))]
    assert not bad, f"{len(bad)} paged events carry an id not in the numeric form, e.g. {bad[:3]!r}"
    assert len(ids) == len(set(ids)) == _TOTAL, (
        f"paging should return each of the {_TOTAL} events once; got {len(ids)} events, "
        f"{len(set(ids))} distinct"
    )
    got = sorted(e["message"] for e in events)
    assert got == sent, (
        f"the paged messages differ from those written: {len(set(sent) - set(got))} missing, "
        f"{len(set(got) - set(sent))} unexpected"
    )
    stamps = [e["timestamp"] for e in events]
    assert stamps == sorted(stamps), "events across pages are not in ascending timestamp order"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
