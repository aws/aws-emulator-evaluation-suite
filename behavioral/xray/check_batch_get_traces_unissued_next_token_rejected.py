"""batch-get-traces-unissued-next-token-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-traces-unissued-next-token-rejected"
GROUP = "trace-pagination"
SERVICES = ["xray"]

_FORGED_TOKEN = "YmF0Y2gtdHJhY2VzLWN1cnNvci1tYWRlLXVwLWJ5LWNhbGxlcg=="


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


def _segment_ids(xr, trace_id: str) -> list:
    traces = xr.batch_get_traces(TraceIds=[trace_id])["Traces"]
    return [seg["Id"] for t in traces if t["Id"] == trace_id for seg in t["Segments"]]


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
    """BatchGetTraces refuses a NextToken, here one it never issued, as not supported, while the
    same request without the token returns the segment written for the trace.
    """
    xr = ctx.client("xray")
    now = time.time()
    trace_id = _trace_id(now)
    seg_id = secrets.token_hex(8)
    segment = {
        "id": seg_id,
        "name": ctx.unique_name("sim2real-batchtok-"),
        "trace_id": trace_id,
        "start_time": now - 4.0,
        "end_time": now - 3.0,
    }
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(segment)])
    assert put["UnprocessedTraceSegments"] == [], (
        f"the segment must be accepted before the read is graded: {put['UnprocessedTraceSegments']!r}"
    )

    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 40.0))
    got = _wait_for(lambda: _segment_ids(xr, trace_id), lambda ids: seg_id in ids,
                    budget_s=budget, what="the written segment appearing in BatchGetTraces")
    assert got == [seg_id], f"the trace must hold exactly the one written segment; held {got!r}"

    code, message = _refusal(
        lambda: xr.batch_get_traces(TraceIds=[trace_id], NextToken=_FORGED_TOKEN)
    )
    expected = ("InvalidRequestException", "NextToken is currently not supported")
    assert (code, message) == expected, (
        f"a NextToken the service never issued must be refused with {expected!r}; got code "
        f"{code!r} message {message!r}"
    )

    again = _segment_ids(xr, trace_id)
    assert again == [seg_id], (
        f"after the refused page request the read without a token must still return the "
        f"written segment; returned {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
