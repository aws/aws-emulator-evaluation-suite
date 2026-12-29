"""filter-log-events-unclosed-delimited-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-unclosed-delimited-pattern-rejected"
GROUP = "filter-patterns"
SERVICES = ["logs"]

_LINES = {
    "row1": "row1 INFO 200",
    "row2": "row2 WARN 429",
    "row3": "row3 ERROR 500",
}

_CLOSED = "[id, level, code >= 429]"
_UNCLOSED = "[id, level, code >= 429"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _ids(logs, group: str, pattern: str | None, deadline: float) -> set[str]:
    """The row ids of every event FilterLogEvents returns for ``pattern``, all pages read."""
    request = {"logGroupName": group}
    if pattern is not None:
        request["filterPattern"] = pattern
    found: set[str] = set()
    while True:
        page = logs.filter_log_events(**request)
        found.update(e["message"].split(" ", 1)[0] for e in page["events"])
        token = page.get("nextToken")
        if not token or time.monotonic() > deadline:
            return found
        request["nextToken"] = token


def _settled(logs, group: str, pattern: str | None, want: set[str], budget_s: float) -> set[str]:
    """Read ``pattern`` until it answers ``want`` or the budget runs out; returns the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _ids(logs, group, pattern, deadline)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1.5)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """FilterLogEvents refuses a space-delimited pattern that opens with [ and never closes it with
    InvalidParameterException, while the same fields inside [ ] select the rows the condition keeps.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fle-unclosed-")
    stream = "bracket-rows"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 90_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + i * 1000, "message": line}
                   for i, line in enumerate(_LINES.values())],
    )

    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(10.0, min(60.0, left / 3))
    stored = _settled(logs, group, None, set(_LINES), budget)
    assert stored == set(_LINES), f"the unfiltered read never held all three rows; got {sorted(stored)!r}"

    selected = _settled(logs, group, _CLOSED, {"row2", "row3"}, 20.0)
    assert selected == {"row2", "row3"}, (
        f"the closed pattern should keep the rows with code >= 429; got {sorted(selected)!r}"
    )

    got = _refusal(lambda: logs.filter_log_events(logGroupName=group, filterPattern=_UNCLOSED))
    assert got == (
        "InvalidParameterException",
        "If a filter pattern starts with '[' it must end with ']'",
    ), (
        f"an unclosed [ should be refused; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
