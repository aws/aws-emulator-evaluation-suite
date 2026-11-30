"""aggregate-summaries-pattern-below-min-length-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aggregate-summaries-pattern-below-min-length-rejected"
GROUP = "log-group-summaries"
SERVICES = ["logs"]

_LENGTH_CLAUSE = (
    "Value at 'logGroupNamePattern' failed to satisfy constraint: "
    "Member must have length greater than or equal to 3"
)
_PATTERN_CLAUSE = (
    "Value at 'logGroupNamePattern' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: "
    "(\\^?[\\.\\-_\\/#A-Za-z0-9]{3,512})|"
    "(\\^?[\\.\\-_\\/#A-Za-z0-9]{3,24})(\\|\\^?[\\.\\-_\\/#A-Za-z0-9]{3,24}){0,4}"
)
_PREAMBLE = "2 validation errors detected: "


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _summaries(logs, pattern: str) -> list:
    return logs.list_aggregate_log_group_summaries(
        groupBy="DATA_SOURCE_NAME_AND_TYPE", logGroupNamePattern=pattern
    )["aggregateLogGroupSummaries"]


def _unknown_source_count(logs, pattern: str) -> int:
    """Log groups ``pattern`` counts under the Unknown data source name and type, over every page."""
    total, token = 0, None
    while True:
        kwargs = {"groupBy": "DATA_SOURCE_NAME_AND_TYPE", "logGroupNamePattern": pattern}
        if token:
            kwargs["nextToken"] = token
        page = logs.list_aggregate_log_group_summaries(**kwargs)
        for summary in page["aggregateLogGroupSummaries"]:
            keys = {g["key"]: g["value"] for g in summary["groupingIdentifiers"]}
            if keys == {"dataSource.Name": "Unknown", "dataSource.Type": "Unknown"}:
                total += summary["logGroupCount"]
        token = page.get("nextToken")
        if not token:
            return total


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """ListAggregateLogGroupSummaries refuses a 2-character logGroupNamePattern with both the
    minimum-length and the pattern violation, in either order, while a 3-character pattern taken
    from a created log group's name is accepted and counts that group.
    """
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-behav-aggmin-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _delete_group() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete_group)

    logs.create_log_stream(logGroupName=group, logStreamName="events")
    logs.put_log_events(
        logGroupName=group,
        logStreamName="events",
        logEvents=[{"timestamp": int(time.time() * 1000), "message": "one ingested event"}],
    )

    short = group[-3:]
    start = time.monotonic()
    deadline = start + max(10.0, min(420.0, _time_left(ctx) - 30.0))
    counted = _unknown_source_count(logs, short)
    while counted < 1 and time.monotonic() < deadline:
        time.sleep(2)
        counted = _unknown_source_count(logs, short)
    assert counted >= 1, (
        f"a 3-character pattern from the created group's name counted {counted} groups after "
        f"{time.monotonic() - start:.0f}s of reads, expected it"
    )

    # The SDK would refuse the short value itself; the service's own answer is the subject.
    raw = ctx.client("logs", config=Config(parameter_validation=False))
    code, msg = _error(lambda: _summaries(raw, "#q"))
    assert code == "InvalidParameterException", f"a 2-character pattern gave {code!r}"
    # The two violations are reported in no fixed order; the expected text follows AWS's order.
    if msg.find(_PATTERN_CLAUSE) < msg.find(_LENGTH_CLAUSE):
        expected = f"{_PREAMBLE}{_PATTERN_CLAUSE}; {_LENGTH_CLAUSE}"
    else:
        expected = f"{_PREAMBLE}{_LENGTH_CLAUSE}; {_PATTERN_CLAUSE}"
    assert msg == expected, f"2-character pattern message was {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
