"""filter-log-events-third-regex-in-one-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-third-regex-in-one-pattern-rejected"
GROUP = "filter-patterns"
SERVICES = ["logs"]

_RECORD = {"zone": "west-7", "tier": "gold", "role": "edge"}


def _code_and_text(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises instead."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted and answered {reply!r}")


def _undo(fn, *missing: str):
    def go() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return go


def _messages(logs, group: str, span, pattern: str) -> list[str]:
    seen: list[str] = []
    for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=span[0], endTime=span[1], filterPattern=pattern):
        seen += [e["message"] for e in page["events"]]
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSON filter pattern holds at most two `%regex%` terms: two select the matching event, and the
    same pattern with a third regex is refused, while that third term as a literal string is accepted.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lgrx3-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda g=group: logs.delete_log_group(logGroupName=g),
                         "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="only")
    at = int(time.time() * 1000) - 60_000
    record = json.dumps(_RECORD)
    logs.put_log_events(logGroupName=group, logStreamName="only", logEvents=[
        {"timestamp": at, "message": record},
        {"timestamp": at + 1000, "message": json.dumps({**_RECORD, "tier": "iron"})},
    ])
    span = (at - 1000, at + 2000)

    two = "{ $.zone = %^west-[0-9]$% && $.tier = %^go% }"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    until = time.monotonic() + budget
    stored = _messages(logs, group, span, "")
    while len(stored) < 2:
        assert time.monotonic() < until, f"after {budget:.0f}s the group held {stored!r}"
        time.sleep(2)
        stored = _messages(logs, group, span, "")
    hits = _messages(logs, group, span, two)
    assert hits == [record], f"the two-regex pattern selected {hits!r}, expected only {record!r}"

    literal = "{ $.zone = %^west-[0-9]$% && $.tier = %^go% && $.role = \"edge\" }"
    assert _messages(logs, group, span, literal) == [record], (
        "two regex terms plus a literal third term must still select the gold record"
    )

    three = "{ $.zone = %^west-[0-9]$% && $.tier = %^go% && $.role = %ed% }"
    got = _code_and_text(lambda: logs.filter_log_events(
        logGroupName=group, startTime=span[0], endTime=span[1], filterPattern=three))
    assert got == (
        "InvalidParameterException",
        "Your input has exceeded the maximum of 2 regular expressions per filter pattern.",
    ), f"{three!r} was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
