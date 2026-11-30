"""get-trace-summaries-unissued-next-token-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-trace-summaries-unissued-next-token-rejected"
GROUP = "trace-pagination"
SERVICES = ["xray"]

_FORGED_TOKEN = "c2ltMnJlYWwtbm90LWlzc3VlZC1ieS10aGUtc2VydmljZQ=="


def _trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Reads until ``done(value)``; backs off from 2 s and raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetTraceSummaries refuses a NextToken it never issued with InvalidRequestException, while
    the identical query without the token lists the trace written for it.
    """
    xr = ctx.client("xray")
    marker = "t" + secrets.token_hex(8)
    now = time.time()
    trace_id = _trace_id(now)
    segment = {
        "id": secrets.token_hex(8),
        "name": ctx.unique_name("sim2real-sumtok-"),
        "trace_id": trace_id,
        "start_time": now - 2.0,
        "end_time": now - 1.0,
        "annotations": {"run_marker": marker},
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(segment)])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the segment must be accepted before the query is graded: {put['UnprocessedTraceSegments']!r}"
    )

    query = {
        "StartTime": now - 600.0,
        "EndTime": now + 60.0,
        "FilterExpression": f'annotation.run_marker = "{marker}"',
    }

    def listed() -> list:
        return [s["Id"] for s in xr.get_trace_summaries(**query)["TraceSummaries"]]

    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 40.0))
    ids = _wait_for(listed, lambda got: trace_id in got, budget_s=budget,
                    what="the written trace appearing in GetTraceSummaries")
    assert ids == [trace_id], (
        f"the run-scoped filter must list exactly the one trace written for it; listed {ids!r}"
    )

    code, message = _refusal(lambda: xr.get_trace_summaries(**query, NextToken=_FORGED_TOKEN))
    expected = ("InvalidRequestException", f"Invalid token {_FORGED_TOKEN}")
    assert (code, message) == expected, (
        f"a NextToken the service never issued must be refused with {expected!r}; got code "
        f"{code!r} message {message!r}"
    )

    again = listed()
    assert again == [trace_id], (
        f"after the refused page request the same query without a token must still list the "
        f"trace; listed {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
