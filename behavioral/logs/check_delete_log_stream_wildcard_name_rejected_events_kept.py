"""delete-log-stream-wildcard-name-rejected-events-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-log-stream-wildcard-name-rejected-events-kept"
GROUP = "validation"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _refused_eventually(fn) -> tuple[str, str]:
    """Poll ``fn`` until it is refused, then return ``(code, message)``; a delete propagates."""
    for attempt in range(10):
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the read kept succeeding after the stream was deleted")


def _stream_messages(logs, group: str, stream: str) -> list[str]:
    """Every message in the stream, following the forward token until it stops advancing."""
    messages: list[str] = []
    kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    for _ in range(20):
        resp = logs.get_log_events(**kwargs)
        messages.extend(e["message"] for e in resp["events"])
        if resp["nextForwardToken"] == kwargs.get("nextToken"):
            return messages
        kwargs["nextToken"] = resp["nextForwardToken"]
    raise AssertionError(f"GetLogEvents kept advancing its token after 20 pages: {messages!r}")


def _wait_for_message(logs, group: str, stream: str, text: str) -> list[str]:
    """Poll GetLogEvents until ``text`` is readable; ingestion is eventually consistent."""
    seen: list[str] = []
    for attempt in range(10):
        seen = _stream_messages(logs, group, stream)
        if text in seen:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"event {text!r} never became readable; stream held {seen!r}")


def _stream_names(logs, group: str, prefix: str) -> list[str]:
    names: list[str] = []
    pages = logs.get_paginator("describe_log_streams").paginate(
        logGroupName=group, logStreamNamePrefix=prefix
    )
    for page in pages:
        names.extend(s["logStreamName"] for s in page["logStreams"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteLogStream treats '*' as a forbidden character, never a wildcard: the refused call
    leaves the matching stream and its events intact, and the exact name then deletes it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-wc-")
    stream = ctx.unique_name("sim2real-behav-wc-stream-")
    wildcard = stream[:-4] + "*"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_stream(logGroupName=group, logStreamName=stream),
        "ResourceNotFoundException",
    ))

    payload = f"order accepted {ctx.unique_name('ref-')}"
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": payload}],
    )
    _wait_for_message(logs, group, stream, payload)

    got = _refusal(lambda: logs.delete_log_stream(logGroupName=group, logStreamName=wildcard))
    expected = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logStreamName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [^:*]*",
    )
    assert got == expected, f"a stream name holding '*' was refused with {got!r}, expected {expected!r}"

    remaining = _stream_names(logs, group, stream[:-4])
    assert remaining == [stream], (
        f"after the refused delete the group lists {remaining!r} under the prefix, expected only "
        "the stream the wildcard would have matched"
    )
    kept = _stream_messages(logs, group, stream)
    assert kept == [payload], f"the stream's events changed after the refused delete: {kept!r}"

    logs.delete_log_stream(logGroupName=group, logStreamName=stream)
    gone = _refused_eventually(
        lambda: logs.get_log_events(logGroupName=group, logStreamName=stream)
    )
    assert gone == ("ResourceNotFoundException", "The specified log stream does not exist."), (
        f"reading the deleted stream answered {gone!r}"
    )
    left = _stream_names(logs, group, stream[:-4])
    for attempt in range(10):
        if not left:
            break
        time.sleep(min(2 ** attempt, 8))
        left = _stream_names(logs, group, stream[:-4])
    assert left == [], f"DescribeLogStreams still lists {left!r} after the exact-name delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
