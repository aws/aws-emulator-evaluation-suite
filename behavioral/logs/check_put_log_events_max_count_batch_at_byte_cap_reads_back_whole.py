"""put-log-events-max-count-batch-at-byte-cap-reads-back-whole."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-max-count-batch-at-byte-cap-reads-back-whole"
GROUP = "log-events"
SERVICES = ["logs"]

# A batch is sized as the UTF-8 bytes of its messages plus a fixed 26 bytes for every event.
BYTE_CAP = 1_048_576
EVENT_COST = 26
MAX_EVENTS = 10_000


def _gone_ok(undo, *missing: str):
    """A cleanup that runs ``undo``; only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _sized_batch(first_ms: int, total: int) -> list[dict]:
    """MAX_EVENTS ASCII events, strictly ascending in time, whose batch size is exactly ``total``."""
    body = total - EVENT_COST * MAX_EVENTS
    base, extra = divmod(body, MAX_EVENTS)
    batch = []
    for n in range(MAX_EVENTS):
        width = base + (1 if n < extra else 0)
        head = f"row{n:05d}:"
        batch.append({"timestamp": first_ms + n, "message": head + "z" * (width - len(head))})
    return batch


def _batch_size(batch: list[dict]) -> int:
    return sum(len(e["message"].encode("utf-8")) + EVENT_COST for e in batch)


def _whole_stream(logs, group: str, stream: str) -> list[str]:
    """Every message in the stream from its head, following forward tokens to the end."""
    texts: list[str] = []
    req = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    for _ in range(12):
        page = logs.get_log_events(**req)
        texts.extend(e["message"] for e in page["events"])
        if not page["events"] or page["nextForwardToken"] == req.get("nextToken"):
            return texts
        req["nextToken"] = page["nextForwardToken"]
    raise AssertionError(f"GetLogEvents still had pages after {len(texts)} messages")


def _read_count(logs, group: str, stream: str, count: int, budget_s: float = 90.0) -> list[str]:
    """Poll the stream until ``count`` messages are readable; stored events can lag the put."""
    stop = time.monotonic() + budget_s
    while True:
        texts = _whole_stream(logs, group, stream)
        if len(texts) >= count:
            return texts
        if time.monotonic() > stop:
            raise AssertionError(f"{len(texts)} of {count} messages readable after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch at both PutLogEvents maxima at once, 10,000 events sized with their 26-byte overheads
    to exactly 1,048,576 bytes, is accepted whole and every message reads back in timestamp order.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-maxbatch-")
    stream = "maxima"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    batch = _sized_batch(int(time.time() * 1000) - 60_000, BYTE_CAP)
    assert len(batch) == MAX_EVENTS, f"built {len(batch)} events, not {MAX_EVENTS}"
    assert _batch_size(batch) == BYTE_CAP, f"batch sizes to {_batch_size(batch)}, not {BYTE_CAP}"

    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=batch)
    assert "rejectedLogEventsInfo" not in resp, (
        f"an at-cap batch reported rejected events: {resp['rejectedLogEventsInfo']!r}"
    )

    sent = [e["message"] for e in batch]
    stored = _read_count(logs, group, stream, len(sent))
    assert len(stored) == len(sent), f"stream holds {len(stored)} messages, {len(sent)} were sent"
    wrong = [n for n, (got, want) in enumerate(zip(stored, sent)) if got != want]
    assert not wrong, (
        f"{len(wrong)} messages differ from what was sent, first at position {wrong[0]}: "
        f"{stored[wrong[0]][:24]!r} for {sent[wrong[0]][:24]!r}"
    )
    stored_size = sum(len(t.encode("utf-8")) + EVENT_COST for t in stored)
    assert stored_size == BYTE_CAP, f"stored messages size to {stored_size}, not {BYTE_CAP}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
