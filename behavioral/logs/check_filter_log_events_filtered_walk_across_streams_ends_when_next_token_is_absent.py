"""filter-log-events-filtered-walk-across-streams-ends-when-next-token-is-absent."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-filtered-walk-across-streams-ends-when-next-token-is-absent"
GROUP = "filter-pagination"
SERVICES = ["logs"]

_STREAMS = ("ingest-a", "ingest-b")
_PER_STREAM = 4


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(logs, group: str, pattern: str, limit: int, ctx) -> tuple[list[dict], list[int]]:
    """All pages of one filtered query: the events in page order and each page's size."""
    events: list[dict] = []
    sizes: list[int] = []
    kwargs = {"logGroupName": group, "filterPattern": pattern, "limit": limit}
    seen_tokens: set[str] = set()
    while (ctx.time_left() or 900.0) > 30:
        resp = logs.filter_log_events(**kwargs)
        page = resp["events"]
        assert len(page) <= limit, f"a page held {len(page)} events over limit={limit}"
        events.extend(page)
        sizes.append(len(page))
        token = resp.get("nextToken")
        if not token:
            return events, sizes
        assert isinstance(token, str) and token, f"nextToken was {token!r}"
        assert token not in seen_tokens, f"nextToken repeated after {len(sizes)} pages"
        seen_tokens.add(token)
        assert len(sizes) < 40, f"still paging after {len(sizes)} pages of limit={limit}"
        kwargs["nextToken"] = token
    raise AssertionError(f"ran out of time after {len(sizes)} pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following nextToken through a filtered FilterLogEvents query over two streams returns each
    matching event exactly once and no other, and only the last page omits nextToken.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-walk-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=group: logs.delete_log_group(logGroupName=n),
                             "ResourceNotFoundException"))

    now = int(time.time() * 1000)
    wanted: set[str] = set()
    every: set[str] = set()
    for s, stream in enumerate(_STREAMS):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        batch = []
        for i in range(_PER_STREAM):
            ts = now + 10 * i + s
            hit = f"{stream} seq={i} outcome MATCHED"
            miss = f"{stream} seq={i} outcome SKIPPED"
            batch.append({"timestamp": ts, "message": hit})
            batch.append({"timestamp": ts + 2, "message": miss})
            wanted.add(hit)
            every.update((hit, miss))
        logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=batch)

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(90.0, left - 90.0))
    while True:
        seen, _ = _walk(logs, group, "", 10000, ctx)
        if {e["message"] for e in seen} == every:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(seen)} of {len(every)} events became searchable")
        time.sleep(2)

    events, sizes = _walk(logs, group, "MATCHED", 3, ctx)
    messages = [e["message"] for e in events]
    assert sorted(messages) == sorted(wanted), (
        f"the walk returned {sorted(messages)!r}, expected each of {sorted(wanted)!r} once"
    )
    ids = [e["eventId"] for e in events]
    assert len(set(ids)) == len(ids), f"an eventId appeared on two pages: {ids!r}"
    assert sum(sizes) == len(wanted) and len(sizes) >= 3, (
        f"page sizes {sizes!r} for {len(wanted)} matches at limit=3"
    )
    streams = {e["logStreamName"] for e in events}
    assert streams == set(_STREAMS), f"matched events came from streams {sorted(streams)!r}"
    stamps = [e["timestamp"] for e in events]
    assert stamps == sorted(stamps), f"the walk was not oldest first: {stamps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
