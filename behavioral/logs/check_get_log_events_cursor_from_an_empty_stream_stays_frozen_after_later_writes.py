"""get-log-events-cursor-from-an-empty-stream-stays-frozen-after-later-writes."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-events-cursor-from-an-empty-stream-stays-frozen-after-later-writes"
GROUP = "environment-fidelity"
SERVICES = ["logs"]

_RETENTION_DAYS = 7


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetLogEvents on a never-written stream returns no events and a forward token that holds
    still. That token stays frozen at the empty position even once later events land and become
    independently visible, so a tailer must take its cursor from a stream already written to.
    """
    logs = ctx.client("logs")
    group = _group(ctx, logs)
    stream = f"runtime-logs-{uuid.uuid4()}"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    first = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)
    assert first["events"] == [], f"a never-written stream returned events {first['events']!r}"
    stale_cursor = first["nextForwardToken"]
    assert stale_cursor, f"GetLogEvents on an empty stream returned no nextForwardToken: {first!r}"
    again = logs.get_log_events(logGroupName=group, logStreamName=stream, nextToken=stale_cursor,
                                startFromHead=True)
    assert again["events"] == [], f"re-reading the empty stream returned events {again['events']!r}"
    assert again["nextForwardToken"] == stale_cursor, (
        "at the end of an empty stream the forward token must come back unchanged, got a different token"
    )

    base = int(time.time() * 1000) - 60_000
    messages = [f"event-{i}-{uuid.uuid4()}" for i in range(3)]
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": base + i * 1000, "message": m}
                                   for i, m in enumerate(messages)])

    live = _poll(lambda: _read_from(logs, group, stream, None), lambda evs: len(evs) >= 3,
                timeout_s=90.0, description="a fresh read from the head sees the 3 events this check just wrote")
    assert [m for _, m in live] == messages, (
        f"a fresh independent read from the head returned {[m for _, m in live]!r}, expected "
        f"{messages!r} in timestamp order with no duplicates"
    )
    assert [t for t, _ in live] == [base + i * 1000 for i in range(3)], (
        f"event timestamps came back {[t for t, _ in live]!r}"
    )

    for attempt in range(3):
        stale = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                    nextToken=stale_cursor, startFromHead=True)
        assert stale["events"] == [], (
            f"re-poll {attempt} of the pre-write cursor returned events {stale['events']!r}; this "
            "cursor was minted before the stream had ever been written to and must stay frozen even "
            "though the 3 events above are now independently visible"
        )
        assert stale["nextForwardToken"] == stale_cursor, (
            f"re-poll {attempt} of the pre-write cursor returned a different forward token "
            f"{stale['nextForwardToken']!r} than the one passed in {stale_cursor!r}; a cursor minted "
            "on a never-written stream must echo itself back unchanged rather than advance onto "
            "events written after it was minted"
        )
        time.sleep(2.0)


def _read_from(logs, group, stream, token):
    """Every event forward of `token` (or the head), following nextForwardToken until it holds still."""
    out = []
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        resp = logs.get_log_events(**kw)
        out.extend((e["timestamp"], e["message"]) for e in resp["events"])
        if resp["nextForwardToken"] == token:
            return out
        token = resp["nextForwardToken"]


def _group(ctx, logs):
    """A tagged runtime log group with a 7-day retention, deleted on cleanup."""
    name = f"/aws/bedrock-agentcore/runtimes/{ctx.unique_name('sim2real-agenttail-')}-DEFAULT"
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, name))
    logs.put_retention_policy(logGroupName=name, retentionInDays=_RETENTION_DAYS)
    return name


def _drop_group(logs, name):
    """Delete the group; a group already gone is fine, any other failure raises."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate holds; raise naming the last observation on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
