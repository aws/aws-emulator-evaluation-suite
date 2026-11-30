"""put-log-events-identical-batch-resent-is-stored-each-time."""
from __future__ import annotations

import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-identical-batch-resent-is-stored-each-time"
GROUP = "ingestion"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stream_events(logs, group: str, stream: str) -> list[tuple[int, str]]:
    """Every (timestamp, message) in the stream, following the forward token to its end."""
    seen: list[tuple[int, str]] = []
    kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    while True:
        page = logs.get_log_events(**kwargs)
        seen.extend((e["timestamp"], e["message"]) for e in page["events"])
        token = page["nextForwardToken"]
        if token == kwargs.get("nextToken"):
            return seen
        kwargs["nextToken"] = token


def _poll_stream(logs, group, stream, want: Counter, budget_s: float = 90.0) -> list:
    """Read the stream until its multiset of events equals ``want``; raise with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _stream_events(logs, group, stream)
        if Counter(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"stream held {sorted(Counter(got).items())!r}, expected {sorted(want.items())!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutLogEvents accepts an identical batch resent twice with the sequence token the first send
    returned, rejecting nothing, and the stream then stores all three copies of each event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-replay-")
    stream = "ingest"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 30_000
    batch = [
        {"timestamp": base, "message": "order 1 accepted"},
        {"timestamp": base + 10, "message": "order 2 accepted"},
    ]
    first = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=batch)
    assert "rejectedLogEventsInfo" not in first, f"first batch had rejections: {first!r}"
    once = Counter((e["timestamp"], e["message"]) for e in batch)
    _poll_stream(logs, group, stream, once)

    used_token = first.get("nextSequenceToken")
    assert isinstance(used_token, str) and used_token, f"the first send returned no sequence token: {first!r}"
    for attempt in (2, 3):
        again = logs.put_log_events(
            logGroupName=group, logStreamName=stream, logEvents=batch, sequenceToken=used_token
        )
        assert "rejectedLogEventsInfo" not in again, (
            f"resend {attempt} of the identical batch reported rejections: {again.get('rejectedLogEventsInfo')!r}"
        )

    thrice = Counter({k: 3 * v for k, v in once.items()})
    stored = _poll_stream(logs, group, stream, thrice)
    assert len(stored) == 6, f"three sends of a 2-event batch must store 6 events, read {len(stored)}"

    # A later read still holds exactly three copies: duplicates are not collapsed after the fact.
    later = Counter(_stream_events(logs, group, stream))
    assert later == thrice, f"a second read returned {sorted(later.items())!r}, expected each event 3 times"

    deadline = time.monotonic() + 60
    while True:
        pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group, filterPattern='"order 1"')
        matches = [e["message"] for page in pages for e in page["events"]]
        if len(matches) >= 3 or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert matches == ["order 1 accepted"] * 3, (
        f"a filter for one event of the batch must match its 3 stored copies, got {matches!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
