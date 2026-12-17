"""put-log-events-event-past-batch-byte-limit-rejected."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-event-past-batch-byte-limit-rejected"
GROUP = "validation"
SERVICES = ["logs"]

# A batch is at most 1,048,576 bytes, counted as the UTF-8 message plus 26 bytes per event.
_BATCH_LIMIT = 1_048_576
_EVENT_OVERHEAD = 26
_AT_LIMIT = _BATCH_LIMIT - _EVENT_OVERHEAD
_PAST_LIMIT = _AT_LIMIT + 1
_EXPECTED_REFUSAL = (
    "InvalidParameterException",
    f"Log event too large: {_PAST_LIMIT + _EVENT_OVERHEAD} bytes exceeds limit of {_BATCH_LIMIT}",
)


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _message(label: str, size: int) -> str:
    """An ASCII message of exactly ``size`` bytes: a label, a filler run and a closing marker."""
    head = f"{label}:"
    tail = f":end-of-{label}"
    text = head + "x" * (size - len(head) - len(tail)) + tail
    assert len(text.encode("utf-8")) == size, f"built {len(text.encode('utf-8'))} bytes, not {size}"
    return text


def _stream_events(logs, group: str, stream: str) -> list[dict]:
    """Every event in the stream from its head, following nextForwardToken until it repeats."""
    events: list[dict] = []
    kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    for _ in range(20):
        page = logs.get_log_events(**kwargs)
        events.extend(page["events"])
        token = page["nextForwardToken"]
        if kwargs.get("nextToken") == token:
            return events
        kwargs["nextToken"] = token
    raise AssertionError(f"GetLogEvents never repeated its forward token; {len(events)} events read")


def _poll_events(ctx, logs, group: str, stream: str, want: int) -> list[dict]:
    """Read the stream until it holds ``want`` events, within the check's remaining time."""
    budget_s = max(30.0, min(180.0, (ctx.time_left() or 900.0) - 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        events = _stream_events(logs, group, stream)
        if len(events) >= want:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream held {len(events)} event(s) after {budget_s:.0f}s, expected {want}"
            )
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A single event filling the 1,048,576-byte batch exactly (message plus 26 bytes) is stored
    whole; one byte more is refused and stores nothing, while a small event after it is stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-logs-batchlimit-")
    stream = "batch-limit"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base_ms = int(time.time() * 1000) - 60_000
    at_limit = _message("at-limit", _AT_LIMIT)
    resp = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base_ms, "message": at_limit}],
    )
    assert "rejectedLogEventsInfo" not in resp, (
        f"the at-limit event came back rejected: {resp.get('rejectedLogEventsInfo')!r}"
    )

    past = _message("past-limit", _PAST_LIMIT)
    got = _refusal(
        lambda: logs.put_log_events(
            logGroupName=group,
            logStreamName=stream,
            logEvents=[{"timestamp": base_ms + 1, "message": past}],
        )
    )
    assert got == _EXPECTED_REFUSAL, (
        f"a {_PAST_LIMIT}-byte event was answered {got!r}, expected {_EXPECTED_REFUSAL!r}"
    )

    follow_up = "after-the-refusal"
    resp = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base_ms + 2, "message": follow_up}],
    )
    assert "rejectedLogEventsInfo" not in resp, (
        f"the small event came back rejected: {resp.get('rejectedLogEventsInfo')!r}"
    )

    events = _poll_events(ctx, logs, group, stream, 2)
    shapes = [(e["timestamp"] - base_ms, len(e["message"].encode("utf-8"))) for e in events]
    assert shapes == [(0, _AT_LIMIT), (2, len(follow_up))], (
        f"stream holds (timestamp offset, bytes) {shapes!r}, expected "
        f"{[(0, _AT_LIMIT), (2, len(follow_up))]!r}: the refused event must be absent"
    )
    assert hashlib.sha256(events[0]["message"].encode("utf-8")).hexdigest() == hashlib.sha256(
        at_limit.encode("utf-8")
    ).hexdigest(), (
        f"the at-limit event read back with different content; tail {events[0]['message'][-24:]!r}"
    )
    assert events[1]["message"] == follow_up, (
        f"the small event read back as {events[1]['message']!r}, expected {follow_up!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
