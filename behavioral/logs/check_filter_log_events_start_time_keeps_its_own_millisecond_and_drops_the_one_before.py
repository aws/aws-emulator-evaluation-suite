"""filter-log-events-start-time-keeps-its-own-millisecond-and-drops-the-one-before."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-start-time-keeps-its-own-millisecond-and-drops-the-one-before"
GROUP = "time-range"
SERVICES = ["logs"]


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


def _window(logs, group: str, deadline: float, **bounds) -> list[tuple[int, str]]:
    """``(timestamp, message)`` of every event FilterLogEvents returns within ``bounds``."""
    request = {"logGroupName": group, **bounds}
    seen: list[tuple[int, str]] = []
    while True:
        page = logs.filter_log_events(**request)
        seen.extend((e["timestamp"], e["message"]) for e in page["events"])
        token = page.get("nextToken")
        if not token or time.monotonic() > deadline:
            return seen
        request["nextToken"] = token


def _converged(logs, group: str, want: list[str], budget_s: float, **bounds) -> list:
    """Read the window until its messages equal ``want`` or the budget runs out; returns the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _window(logs, group, deadline, **bounds)
        if [m for _, m in got] == want or time.monotonic() > deadline:
            return got
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents startTime compares against each event's own timestamp: an event stamped at
    startTime is returned, one stamped a millisecond earlier is not, though both were ingested later.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fle-start-edge-")
    stream = "edge-events"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # Every event is stamped minutes before it is sent, so ingestion time is later than each
    # startTime used below: only the event timestamp can decide what a window keeps.
    edge = int(time.time() * 1000) - 300_000
    stamps = {
        "far-before": edge - 60_000,
        "just-before": edge - 1,
        "at-edge": edge,
        "just-after": edge + 1,
    }
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": ts, "message": name} for name, ts in stamps.items()],
    )

    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(10.0, min(60.0, left / 3))
    deadline = time.monotonic() + budget
    while True:
        everything = _window(logs, group, deadline)
        if {m for _, m in everything} == set(stamps) or time.monotonic() > deadline:
            break
        time.sleep(1.5)
    assert sorted(everything) == sorted((ts, m) for m, ts in stamps.items()), (
        f"the unbounded read should hold the four events as written; got {everything!r}"
    )

    from_edge = _converged(logs, group, ["at-edge", "just-after"], 20.0, startTime=edge)
    assert [m for _, m in from_edge] == ["at-edge", "just-after"], (
        f"startTime={edge} should keep the events at and after it, oldest first; got {from_edge!r}"
    )

    from_before = _converged(
        logs, group, ["just-before", "at-edge", "just-after"], 20.0, startTime=edge - 1
    )
    assert [m for _, m in from_before] == ["just-before", "at-edge", "just-after"], (
        f"one millisecond earlier the boundary event should join; got {from_before!r}"
    )

    # A window opening after the newest event but before every ingestion time is empty.
    past_all = _converged(logs, group, [], 20.0, startTime=edge + 2)
    assert past_all == [], (
        f"startTime after every event timestamp should return none; got {past_all!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
