"""put-log-events-events-past-256-kib-read-back-intact."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-events-past-256-kib-read-back-intact"
GROUP = "data-plane"
SERVICES = ["logs"]

# One byte past the former 256 KiB event ceiling, and a size well inside the 1 MB one.
_SIZES = (262_145, 500_000)
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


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


def _message(label: str, size: int) -> str:
    """An ASCII message of exactly ``size`` bytes, labelled at the head and closed at the tail."""
    head = f"{label}:{size}:"
    tail = f":end-of-{label}"
    body_len = size - len(head) - len(tail)
    reps = body_len // len(_ALPHABET) + 1
    text = head + (_ALPHABET * reps)[:body_len] + tail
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
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Single log events of 262,145 and 500,000 bytes are each accepted with nothing rejected,
    and GetLogEvents returns both messages byte-for-byte at full length, in timestamp order.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-logs-bigevent-")
    stream = "large-events"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base_ms = int(time.time() * 1000) - 60_000
    sent = []
    for offset, size in enumerate(_SIZES):
        message = _message(f"event{offset}", size)
        stamp = base_ms + offset
        resp = logs.put_log_events(
            logGroupName=group,
            logStreamName=stream,
            logEvents=[{"timestamp": stamp, "message": message}],
        )
        assert "rejectedLogEventsInfo" not in resp, (
            f"the {size}-byte event came back rejected: {resp.get('rejectedLogEventsInfo')!r}"
        )
        sent.append((stamp, message))

    events = _poll_events(ctx, logs, group, stream, len(sent))
    assert len(events) == len(sent), (
        f"stream holds {len(events)} events, expected exactly {len(sent)}: "
        f"sizes {[len(e['message']) for e in events]!r}"
    )
    for (stamp, message), got in zip(sent, events):
        size = len(message.encode("utf-8"))
        got_bytes = got["message"].encode("utf-8")
        assert got["timestamp"] == stamp, (
            f"the {size}-byte event read back at timestamp offset {got['timestamp'] - base_ms!r}, "
            f"expected {stamp - base_ms!r}"
        )
        assert len(got_bytes) == size, (
            f"the {size}-byte event read back as {len(got_bytes)} bytes; "
            f"tail {got['message'][-24:]!r}"
        )
        assert hashlib.sha256(got_bytes).hexdigest() == hashlib.sha256(
            message.encode("utf-8")
        ).hexdigest(), (
            f"the {size}-byte event read back with the right length but different content; "
            f"head {got['message'][:24]!r}, tail {got['message'][-24:]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
