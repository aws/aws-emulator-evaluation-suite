"""put-log-events-multibyte-batch-at-utf8-byte-cap-stored-byte-exact."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-multibyte-batch-at-utf8-byte-cap-stored-byte-exact"
GROUP = "representation"
SERVICES = ["logs"]

# PutLogEvents sizes a batch as the UTF-8 bytes of every message plus 26 bytes per event.
_CAP = 1_048_576
_OVERHEAD = 26
_EVENTS = 4
# One code point each of 1, 2, 3 and 4 UTF-8 bytes: 10 bytes in 4 characters.
_UNIT = "ké€\U0001f600"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _utf8_len(text):
    return len(text.encode("utf-8"))


def _fill(label, size):
    """A message of exactly ``size`` UTF-8 bytes: a label, multibyte units, ASCII padding."""
    head = f"{label}|"
    units, pad = divmod(size - _utf8_len(head), _utf8_len(_UNIT))
    text = head + _UNIT * units + "z" * pad
    assert _utf8_len(text) == size, f"built {_utf8_len(text)} bytes for {label}, wanted {size}"
    return text


def _batch(total, start_ms):
    payload = total - _OVERHEAD * _EVENTS
    share, spare = divmod(payload, _EVENTS)
    return [
        {"timestamp": start_ms + i, "message": _fill(f"m{i}", share + (1 if i < spare else 0))}
        for i in range(_EVENTS)
    ]


def _stream_messages(logs, group, stream):
    out, token = [], None
    for _ in range(20):
        req = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            req["nextToken"] = token
        page = logs.get_log_events(**req)
        out.extend(e["message"] for e in page["events"])
        if page["nextForwardToken"] == token or not page["events"]:
            return out
        token = page["nextForwardToken"]
    raise AssertionError(f"GetLogEvents kept paging after {len(out)} events")


def _await_messages(logs, group, stream, want, budget_s=60.0):
    """Read until ``want`` events are visible: GetLogEvents may lag the put that stored them."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _stream_messages(logs, group, stream)
        if len(got) >= want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(got)} of {want} events readable after {budget_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch of multibyte messages whose UTF-8 bytes plus 26 per event total exactly 1,048,576
    is accepted whole, and every message reads back byte for byte in timestamp order.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-utf8cap-")
    stream = "utf8-cap"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    sent = _batch(_CAP, int(time.time() * 1000))
    sized = sum(_utf8_len(e["message"]) + _OVERHEAD for e in sent)
    assert sized == _CAP, f"the batch sizes to {sized} bytes, not the cap {_CAP}"
    chars = sum(len(e["message"]) for e in sent)
    assert chars * 2 < sized, f"messages hold {chars} characters, not mostly multibyte text"

    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=sent)
    assert "rejectedLogEventsInfo" not in resp, (
        f"an at-cap batch reported rejected events: {resp.get('rejectedLogEventsInfo')!r}"
    )

    want = [e["message"] for e in sent]
    got = _await_messages(logs, group, stream, len(want))
    assert len(got) == len(want), f"read back {len(got)} events, sent {len(want)}"
    for i, (g, w) in enumerate(zip(got, want)):
        assert g == w, (
            f"event {i} read back as {_utf8_len(g)} bytes starting {g[:12]!r}, "
            f"sent {_utf8_len(w)} bytes starting {w[:12]!r}"
        )
    stored = sum(_utf8_len(m) + _OVERHEAD for m in got)
    assert stored == _CAP, f"stored messages size to {stored} bytes, not {_CAP}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
