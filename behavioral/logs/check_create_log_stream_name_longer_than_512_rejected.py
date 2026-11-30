"""create-log-stream-name-longer-than-512-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-log-stream-name-longer-than-512-rejected"
GROUP = "log-streams"
SERVICES = ["logs"]

_MAX_STREAM_NAME = 512


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stream_names(logs, group: str) -> set[str]:
    names: set[str] = set()
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        names.update(s["logStreamName"] for s in page["logStreams"])
    return names


def _read_messages(logs, group: str, stream: str, want: str) -> list[str]:
    """Messages in ``stream`` once ``want`` is among them; ingestion is asynchronous."""
    deadline = time.monotonic() + 60
    while True:
        events = logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True
        )["events"]
        seen = [e["message"] for e in events]
        if want in seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{want!r} never became readable from the stream; saw {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A log stream name of 1 or 512 characters is accepted and carries events, while 513
    characters is refused with InvalidParameterException and no stream is created.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lsbound-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))

    shortest = "a"
    longest = "edge-" + "n" * (_MAX_STREAM_NAME - 5)
    too_long = longest + "n"
    assert len(longest) == _MAX_STREAM_NAME and len(too_long) == _MAX_STREAM_NAME + 1

    logs.create_log_stream(logGroupName=group, logStreamName=shortest)
    logs.create_log_stream(logGroupName=group, logStreamName=longest)

    line = f"boundary event {ctx.unique_name('m-')}"
    logs.put_log_events(
        logGroupName=group,
        logStreamName=longest,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": line}],
    )
    seen = _read_messages(logs, group, longest, line)
    assert seen == [line], f"the 512-character stream held {seen!r}, expected only {line!r}"

    code, message = _refused(
        lambda: logs.create_log_stream(logGroupName=group, logStreamName=too_long)
    )
    assert (code, message) == (
        "InvalidParameterException",
        "Invalid LogGroup or LogStream, both must have length less than or equal to "
        f"{_MAX_STREAM_NAME}.",
    ), f"a 513-character stream name was answered {code!r} {message!r}"

    names = _stream_names(logs, group)
    assert names == {shortest, longest}, (
        f"the group lists streams of lengths {sorted(len(n) for n in names)!r}, expected [1, 512]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
