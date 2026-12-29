"""filter-log-events-regex-with-unsupported-symbol-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-regex-with-unsupported-symbol-rejected"
GROUP = "filter-patterns"
SERVICES = ["logs"]


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; returning normally is a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _cleanup(undo, *missing: str):
    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return go


def _states(logs, group: str, span, pattern: str) -> list[str]:
    out: list[str] = []
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, startTime=span[0], endTime=span[1], filterPattern=pattern)
    for page in pages:
        out += [json.loads(e["message"])["state"] for e in page["events"]]
    return sorted(out)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `%regex%` holding a symbol outside the supported set ('!') is refused, while the same
    character written as its `\\xhh` escape is accepted and matches the event that holds it.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lgrxsym-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="s")

    first = int(time.time() * 1000) - 90_000
    logs.put_log_events(logGroupName=group, logStreamName="s", logEvents=[
        {"timestamp": first, "message": json.dumps({"state": "Halt!"})},
        {"timestamp": first + 1000, "message": json.dumps({"state": "Halted"})},
    ])
    span = (first - 1000, first + 3000)

    prefix = "{ $.state = %Halt% }"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    stop = time.monotonic() + budget
    both = _states(logs, group, span, prefix)
    while len(both) < 2:
        assert time.monotonic() < stop, f"{prefix!r} matched {both!r} after {budget:.0f}s"
        time.sleep(2)
        both = _states(logs, group, span, prefix)
    assert both == ["Halt!", "Halted"], f"the plain prefix regex selected {both!r}"

    escaped = "{ $.state = %Halt\\x21% }"
    matched = _states(logs, group, span, escaped)
    assert matched == ["Halt!"], f"{escaped!r} selected {matched!r}, expected only the 'Halt!' record"

    raw = "{ $.state = %Halt!% }"
    got = _refused(lambda: logs.filter_log_events(
        logGroupName=group, startTime=span[0], endTime=span[1], filterPattern=raw))
    assert got == ("InvalidParameterException", "Invalid character(s) in term '%Halt!'"), (
        f"{raw!r} was answered {got!r}"
    )

    after = _states(logs, group, span, escaped)
    assert after == ["Halt!"], f"after the refusal {escaped!r} selected {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
