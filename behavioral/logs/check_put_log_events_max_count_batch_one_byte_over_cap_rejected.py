"""put-log-events-max-count-batch-one-byte-over-cap-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-max-count-batch-one-byte-over-cap-rejected"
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


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` raises; a success raises an AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _sized_batch(first_ms: int, total: int, mark: str) -> list[dict]:
    """MAX_EVENTS ASCII events, strictly ascending in time, whose batch size is exactly ``total``."""
    body = total - EVENT_COST * MAX_EVENTS
    base, extra = divmod(body, MAX_EVENTS)
    batch = []
    for n in range(MAX_EVENTS):
        width = base + (1 if n < extra else 0)
        head = f"{mark}{n:05d}:"
        batch.append({"timestamp": first_ms + n, "message": head + "q" * (width - len(head))})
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """10,000 events one byte over 1,048,576 with their 26-byte overheads counted are refused whole
    with InvalidParameterException naming both sizes, while the same count one byte smaller is stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-maxover-")
    stream = "over-the-cap"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    start = int(time.time() * 1000) - 120_000
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": start, "message": "opening-line"}])
    assert _read_count(logs, group, stream, 1) == ["opening-line"], "the opening event is not stored"

    over = _sized_batch(start + 1, BYTE_CAP + 1, "R")
    assert _batch_size(over) == BYTE_CAP + 1, f"batch sizes to {_batch_size(over)}, not cap + 1"
    bare = sum(len(e["message"].encode("utf-8")) for e in over)
    assert bare + EVENT_COST * MAX_EVENTS > BYTE_CAP > bare, f"messages alone hold {bare} bytes"

    code, message = _refused(
        lambda: logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=over)
    )
    assert (code, message) == (
        "InvalidParameterException",
        f"Upload too large: {BYTE_CAP + 1} bytes exceeds limit of {BYTE_CAP}",
    ), f"the over-cap batch was refused with {code!r}: {message!r}"

    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": start + 20_000, "message": "closing-line"}])
    after = _read_count(logs, group, stream, 2)
    assert after == ["opening-line", "closing-line"], (
        f"after the refusal the stream holds {len(after)} messages, first ones {after[:3]!r}"
    )

    fits = _sized_batch(start + 30_000, BYTE_CAP, "A")
    assert _batch_size(fits) == BYTE_CAP, f"neighbour batch sizes to {_batch_size(fits)}"
    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=fits)
    assert "rejectedLogEventsInfo" not in resp, (
        f"the at-cap neighbour reported rejected events: {resp['rejectedLogEventsInfo']!r}"
    )
    final = _read_count(logs, group, stream, 2 + MAX_EVENTS)
    stored = [t for t in final if t.startswith("A")]
    assert len(final) == 2 + MAX_EVENTS and len(stored) == MAX_EVENTS, (
        f"the stream holds {len(final)} messages, {len(stored)} from the at-cap neighbour"
    )
    assert not any(t.startswith("R") for t in final), "a message of the refused batch was stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
