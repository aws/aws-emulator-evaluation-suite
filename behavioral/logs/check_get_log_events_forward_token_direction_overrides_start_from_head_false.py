"""get-log-events-forward-token-direction-overrides-start-from-head-false."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-events-forward-token-direction-overrides-start-from-head-false"
GROUP = "pagination"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _texts(page) -> list:
    return [e["message"] for e in page["events"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A GetLogEvents nextForwardToken keeps reading forward when startFromHead is false: each page
    and next cursor match the same token read with startFromHead true, not the tail of the stream.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_GetLogEvents.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-gle-fwd-")
    stream = "ordered-stream"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"
    ))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    lines = ["step-alpha", "step-bravo", "step-charlie", "step-delta"]
    base = int(time.time() * 1000) - 7000
    put = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": m} for i, m in enumerate(lines)],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    def read(from_head, token=None):
        args = {"logGroupName": group, "logStreamName": stream, "startFromHead": from_head, "limit": 1}
        if token is not None:
            args["nextToken"] = token
        return logs.get_log_events(**args)

    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(90.0, left - 30.0))
    while True:
        head = read(True)
        tail = read(False)
        if _texts(head) == lines[:1] and _texts(tail) == lines[-1:]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the stream never read head {lines[:1]!r} and tail {lines[-1:]!r}; "
                f"last head {_texts(head)!r}, tail {_texts(tail)!r}"
            )
        time.sleep(1)
    forward = head["nextForwardToken"]
    assert isinstance(forward, str) and forward.startswith("f/") and len(forward) > 2, (
        f"the forward token should be a non-empty 'f/' token, got a {type(forward).__name__}"
    )

    with_head = read(True, forward)
    without_head = read(False, forward)
    assert _texts(with_head) == lines[1:2], (
        f"the forward token with startFromHead true read {_texts(with_head)!r}, expected {lines[1:2]!r}"
    )
    assert _texts(without_head) == lines[1:2], (
        f"the forward token with startFromHead false read {_texts(without_head)!r}, "
        f"expected the next event {lines[1:2]!r} rather than the tail {lines[-1:]!r}"
    )
    assert without_head["nextForwardToken"] == with_head["nextForwardToken"], (
        "the forward token should reach the same next cursor whatever startFromHead says"
    )

    walked = list(_texts(head))
    token = forward
    for _ in range(len(lines) + 2):
        page = read(False, token)
        walked.extend(_texts(page))
        if page["nextForwardToken"] == token:
            break
        token = page["nextForwardToken"]
    assert walked == lines, (
        f"following forward tokens with startFromHead false walked {walked!r}, expected {lines!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
