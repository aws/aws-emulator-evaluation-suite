"""filter-log-events-regex-with-multibyte-character-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-regex-with-multibyte-character-rejected"
GROUP = "filter-pattern-regex"
SERVICES = ["logs"]

_ACCENTED = "order café 17 shipped"
_PLAIN = "order cafe 17 shipped"
_OTHER = "order tea 17 shipped"
_REFUSED = "%café%"
# AWS names the term up to and including the first character it cannot accept.
_REFUSED_UPTO = "%café"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is a failure of the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _matches(logs, group: str, pattern: str) -> set[str]:
    resp = logs.filter_log_events(logGroupName=group, filterPattern=pattern)
    return {e["message"] for e in resp["events"]}


def _poll_set(read, want: set[str], what: str, ctx) -> set[str]:
    """Re-read until ``read()`` equals ``want``; raises with the last answer when time runs out."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(90.0, left - 60.0))
    got: set[str] = set()
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {sorted(want)!r}, last read {sorted(got)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A regex filter pattern holding a multi-byte character is refused with
    InvalidParameterException, while the same regex in ASCII selects its event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-mbregex-")
    stream = "orders"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=group: logs.delete_log_group(logGroupName=n),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": now, "message": _ACCENTED},
            {"timestamp": now + 1, "message": _PLAIN},
            {"timestamp": now + 2, "message": _OTHER},
        ],
    )

    # Positive control: every event is searchable, and the ASCII regex picks exactly its one.
    _poll_set(lambda: _matches(logs, group, ""), {_ACCENTED, _PLAIN, _OTHER},
              "all three events searchable", ctx)
    plain = _matches(logs, group, "%cafe%")
    assert plain == {_PLAIN}, f"ASCII regex %cafe% selected {sorted(plain)!r}"

    code, msg = _refusal(
        lambda: logs.filter_log_events(logGroupName=group, filterPattern=_REFUSED)
    )
    want = ("InvalidParameterException", f"Invalid character(s) in term '{_REFUSED_UPTO}'")
    assert (code, msg) == want, (
        f"a regex with a multi-byte character answered {(code, msg)!r}"
    )

    # The refusal changes nothing: the ASCII regex still selects the same single event.
    again = _matches(logs, group, "%cafe%")
    assert again == {_PLAIN}, f"after the refusal the ASCII regex selected {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
