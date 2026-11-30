"""get-log-events-token-with-unknown-direction-prefix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-events-token-with-unknown-direction-prefix-rejected"
GROUP = "pagination"
SERVICES = ["logs"]

_BAD_TOKEN = ("InvalidParameterException", "The specified nextToken is invalid.")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(read, ready, what: str, budget_s: float = 60.0):
    """Repeat ``read()`` until ``ready(result)``; raise naming ``what`` and the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if ready(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s}s; last answer {result!r}")
        time.sleep(1)


def _messages(page) -> list:
    return [e["message"] for e in page["events"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """GetLogEvents moves a stream cursor with the f/ token it returned, refuses that token once its
    direction prefix is replaced, and the issued token still reads the same next event afterwards.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-gle-dir-")
    stream = "cursor-stream"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"
    ))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 5000
    lines = ["line-one", "line-two", "line-three"]
    put = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": m} for i, m in enumerate(lines)],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    head = _until(
        lambda: logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True, limit=1
        ),
        lambda p: _messages(p) == ["line-one"],
        "the first event at the head of the stream",
    )
    token = head["nextForwardToken"]
    assert token.startswith("f/"), f"a forward token should start with 'f/', got shape {token[:2]!r}"

    def follow():
        return logs.get_log_events(
            logGroupName=group, logStreamName=stream, nextToken=token, limit=1
        )

    control = _until(follow, lambda p: _messages(p) == ["line-two"], "the second event via the token")
    assert control["nextForwardToken"] != token, (
        "a page that returned an event should advance the forward token"
    )

    forged = "x" + token[1:]
    got = _refusal(lambda: logs.get_log_events(
        logGroupName=group, logStreamName=stream, nextToken=forged, limit=1
    ))
    assert got == _BAD_TOKEN, f"a token with direction 'x/' was refused with {got!r}, expected {_BAD_TOKEN!r}"

    again = follow()
    assert _messages(again) == ["line-two"], (
        f"after the refusal the issued token read {_messages(again)!r}, expected ['line-two']"
    )
    assert again["nextForwardToken"] == control["nextForwardToken"], (
        "the issued token should land on the same next cursor before and after the refusal"
    )

    _until(
        lambda: logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True),
        lambda p: _messages(p) == lines,
        f"the whole stream reading {lines!r}",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
