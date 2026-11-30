"""put-log-events-multibyte-batch-one-utf8-byte-over-cap-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-multibyte-batch-one-utf8-byte-over-cap-rejected"
GROUP = "representation"
SERVICES = ["logs"]

# The batch limit counts UTF-8 bytes of each message plus 26 bytes per event, never characters.
_LIMIT = 1_048_576
_PER_EVENT = 26
_COUNT = 3
# Three-byte code points: a batch one byte over in UTF-8 holds about a third as many characters.
_GLYPH = "日"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _nbytes(text):
    return len(text.encode("utf-8"))


def _events(total, first_ms, mark):
    """``_COUNT`` events of CJK text whose UTF-8 size plus overhead is exactly ``total``."""
    body = total - _PER_EVENT * _COUNT
    each, left = divmod(body, _COUNT)
    built = []
    for i in range(_COUNT):
        size = each + (1 if i < left else 0)
        prefix = f"{mark}{i}:"
        glyphs, ascii_tail = divmod(size - _nbytes(prefix), _nbytes(_GLYPH))
        built.append({
            "timestamp": first_ms + i,
            "message": prefix + _GLYPH * glyphs + "." * ascii_tail,
        })
    return built


def _refusal(call):
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the over-cap batch was accepted: {out!r}")


def _read_stream(logs, group, stream):
    seen, cursor = [], None
    for _ in range(20):
        args = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if cursor:
            args["nextToken"] = cursor
        page = logs.get_log_events(**args)
        seen.extend(e["message"] for e in page["events"])
        if not page["events"] or page["nextForwardToken"] == cursor:
            return seen
        cursor = page["nextForwardToken"]
    raise AssertionError(f"GetLogEvents did not stop paging after {len(seen)} events")


def _read_until(logs, group, stream, count, budget_s=60.0):
    """Read until ``count`` events are visible: GetLogEvents may lag the put that stored them."""
    stop = time.monotonic() + budget_s
    while True:
        seen = _read_stream(logs, group, stream)
        if len(seen) >= count:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"only {len(seen)} of {count} events readable after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CJK batch one UTF-8 byte over 1,048,576 (26 bytes per event counted) is refused and
    stores nothing, although its characters are far under; one byte less is accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-utf8over-")
    stream = "utf8-over"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": now, "message": "before-the-oversized-batch"}],
    )
    assert _read_until(logs, group, stream, 1) == ["before-the-oversized-batch"], (
        "the single control event was not readable before the oversized batch"
    )

    over = _events(_LIMIT + 1, now + 1, "o")
    over_bytes = sum(_nbytes(e["message"]) + _PER_EVENT for e in over)
    assert over_bytes == _LIMIT + 1, f"the oversized batch sizes to {over_bytes}, not {_LIMIT + 1}"
    over_chars = sum(len(e["message"]) + _PER_EVENT for e in over)
    assert over_chars < _LIMIT // 2, f"counted in characters the batch is {over_chars}"

    code, message = _refusal(
        lambda: logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=over)
    )
    assert code == "InvalidParameterException", f"expected InvalidParameterException, got {code!r}"
    # The message names the batch limit; the size it reports for the batch is left free.
    assert message.startswith("Upload too large: ") and message.endswith(
        f"exceeds limit of {_LIMIT}"
    ), f"the refusal message does not name the {_LIMIT}-byte limit: {message!r}"

    # GetLogEvents may lag a put, so the read waits for a sentinel put after the refusal; once the
    # sentinel is visible, anything the refused batch had stored would be visible too.
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": now + 5, "message": "after-the-oversized-batch"}],
    )
    after = _read_until(logs, group, stream, 2)
    assert after == ["before-the-oversized-batch", "after-the-oversized-batch"], (
        f"after the refusal and a sentinel the stream holds {len(after)} events with prefixes "
        f"{[m[:3] for m in after]!r}"
    )

    fits = _events(_LIMIT, now + 10, "f")
    accepted = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=fits)
    assert "rejectedLogEventsInfo" not in accepted, (
        f"the at-limit batch reported rejected events: {accepted.get('rejectedLogEventsInfo')!r}"
    )
    final = _read_until(logs, group, stream, 2 + _COUNT)
    want_final = ["before-the-oversized-batch", "after-the-oversized-batch"]
    assert final == want_final + [e["message"] for e in fits], (
        f"after the at-limit batch the stream holds {len(final)} events with prefixes "
        f"{[m[:3] for m in final]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
