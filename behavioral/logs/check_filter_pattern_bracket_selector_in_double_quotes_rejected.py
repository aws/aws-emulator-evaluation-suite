"""filter-pattern-bracket-selector-in-double-quotes-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-pattern-bracket-selector-in-double-quotes-rejected"
GROUP = "filter-pattern"
SERVICES = ["logs"]

_SINGLE = "{ $.['svc.zone'] = \"west\" }"
_DOUBLE = "{ $.[\"svc.zone\"] = \"west\" }"
# The parser stops at the first double quote inside the brackets and names the term up to it.
_EXPECTED_MESSAGE = "Invalid character(s) in term '$.[\"'"


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the double-quoted bracket selector was accepted: {answer.get('events')!r}")


def _messages(logs, group: str, pattern: str, deadline: float) -> list[str]:
    """Every message FilterLogEvents returns for ``pattern``, to the last page."""
    out: list[str] = []
    kwargs = {"logGroupName": group, "filterPattern": pattern}
    while True:
        page = logs.filter_log_events(**kwargs)
        out.extend(e["message"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return out
        if time.monotonic() > deadline:
            raise AssertionError(f"pattern {pattern!r} still paging at the deadline")
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bracket selector must quote a dotted key in single quotes: `$.["svc.zone"]` is refused with
    InvalidParameterException, while the same filter written `$.['svc.zone']` returns the event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dqbracket-")
    stream = "events"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    wanted = '{"svc.zone": "west", "n": 1}'
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": wanted}],
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    while True:
        control = _messages(logs, group, _SINGLE, deadline)
        if control:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the single-quoted bracket selector never returned the event")
        time.sleep(2)
    assert control == [wanted], f"single-quoted bracket selector returned {control!r}"

    code, message = _refusal(lambda: logs.filter_log_events(logGroupName=group,
                                                            filterPattern=_DOUBLE))
    assert (code, message) == ("InvalidParameterException", _EXPECTED_MESSAGE), (
        f"double-quoted bracket selector answered {(code, message)!r}"
    )

    again = _messages(logs, group, _SINGLE, deadline)
    assert again == [wanted], (
        f"after the refusal the single-quoted selector returned {again!r}, expected {[wanted]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
