"""filter-log-events-two-ellipses-in-one-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-two-ellipses-in-one-pattern-rejected"
GROUP = "filter-patterns"
SERVICES = ["logs"]

_HIT = "203.0.113.9 GET /orders 503 41"
_MISS = "203.0.113.9 GET /orders 200 17"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the pattern was expected to be refused, but the search answered {result!r}")


def _messages(logs, group, start_ms, pattern):
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, startTime=start_ms, filterPattern=pattern
    )
    return {e["message"] for page in pages for e in page["events"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A space-delimited pattern may hold one ellipsis: a second one is refused as a duplicate
    field, while the same pattern with a single ellipsis searches the group.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dup-ellipsis-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="edge")

    start_ms = int(time.time() * 1000) - 60_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="edge",
        logEvents=[{"timestamp": start_ms + 60_000, "message": _HIT},
                   {"timestamp": start_ms + 60_001, "message": _MISS}],
    )

    single = "[..., status=503, bytes]"
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        control = _messages(logs, group, start_ms, single)
        if control == {_HIT}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"single-ellipsis pattern {single!r} returned {sorted(control)!r}")
        time.sleep(2)

    doubled = "[..., status=503, ..., bytes]"
    got = _refusal(lambda: logs.filter_log_events(
        logGroupName=group, startTime=start_ms, filterPattern=doubled))
    assert got == ("InvalidParameterException", "Duplicate field '...'"), (
        f"a pattern with two ellipses must be refused as a duplicate field; got {got!r}"
    )

    adjacent = _refusal(lambda: logs.filter_log_events(
        logGroupName=group, startTime=start_ms, filterPattern="[..., ...]"))
    assert adjacent == ("InvalidParameterException", "Duplicate field '...'"), (
        f"two adjacent ellipses must be refused the same way; got {adjacent!r}"
    )

    after = _messages(logs, group, start_ms, single)
    assert after == {_HIT}, f"after the refusals the single-ellipsis search returned {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
