"""filter-log-events-delimited-pattern-with-three-regex-terms-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-delimited-pattern-with-three-regex-terms-rejected"
GROUP = "filter-patterns"
SERVICES = ["logs"]

_LINES = {
    "row1": "row1 GET /alpha 200",
    "row2": "row2 POST /beta 404",
    "row3": "row3 PUT /gamma 503",
    "row4": "row4 PUT /delta 301",
}

# Two regular expressions per filter pattern is the documented ceiling for FilterLogEvents.
_TWO_REGEX = "[id, verb = %^PU%, path = %ta$%, status]"
_THREE_REGEX = "[id, verb = %^PU%, path = %ta$%, status = %^3%]"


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
    """FilterLogEvents accepts a space-delimited pattern holding two regular expressions and selects
    by both, and refuses the same pattern with a third with InvalidParameterException.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fle-regex-cap-")
    stream = "regex-rows"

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
    assert stored == set(_LINES), f"the unfiltered read never held all four rows; got {sorted(stored)!r}"

    # At the ceiling: both expressions apply, so only the PUT row whose path ends in "ta" is kept.
    selected = _settled(logs, group, _TWO_REGEX, {"row4"}, 20.0)
    assert selected == {"row4"}, (
        f"two regular expressions should select only row4; got {sorted(selected)!r}"
    )

    got = _refusal(lambda: logs.filter_log_events(logGroupName=group, filterPattern=_THREE_REGEX))
    assert got == ("InvalidParameterException",
        "Your input has exceeded the maximum of 2 regular expressions per filter pattern.",
    ), (
        f"a third regular expression should be refused; got {got!r}"
    )

    # The refusal leaves the pattern at the ceiling usable on the same group.
    again = _ids(logs, group, _TWO_REGEX, time.monotonic() + 20.0)
    assert again == {"row4"}, f"the two-expression pattern stopped selecting row4: {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
