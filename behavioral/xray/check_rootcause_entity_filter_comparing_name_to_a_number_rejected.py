"""rootcause-entity-filter-comparing-name-to-a-number-rejected."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "rootcause-entity-filter-comparing-name-to-a-number-rejected"
GROUP = "trace-query"
SERVICES = ["xray"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`rootcause.responsetime.entity { name = 5 }` is rejected with InvalidRequestException and an
    exact message, since `name` is a string property; the string form returns exactly the frame.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-console-filters.html
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-flint-motion-")
    tid = _trace_id()
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(service, tid, internal_s=2.0, quartz_s=19.0))])
    assert put["UnprocessedTraceSegments"] == [], f"the segment was not accepted: {put!r}"

    good = f'service("{service}") AND rootcause.responsetime.entity {{ name = "QuartzAPI" }}'
    found = _poll(lambda: [t["Id"] for t in _summaries(xr, good)], lambda ids: ids != [],
                  description="the well-typed root-cause filter matching the frame")
    assert found == [tid], f"the string-typed filter should return exactly {tid!r}, got {found!r}"
    bad = f'service("{service}") AND rootcause.responsetime.entity {{ name = 5 }}'
    code, message = _error(lambda: _summaries(xr, bad))
    assert code == "InvalidRequestException", (
        f"comparing the entity name to a number should be rejected with InvalidRequestException, "
        f"got {code!r}: {message!r}"
    )
    expected_message = "You can't compare property [name] against the Number data type."
    assert message == expected_message, (
        f"the refusal should read {expected_message!r}, got {message!r}"
    )


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _frame(service: str, trace_id: str, internal_s: float, quartz_s: float, *,
           remote: bool = False) -> dict:
    """A root segment with an InternalPipeline subsegment then a QuartzAPI subsegment for the
    downstream call; `remote` adds `namespace: remote` to the QuartzAPI subsegment."""
    start = time.time() - (internal_s + quartz_s) - 5.0
    quartz = {"name": "QuartzAPI", "id": _hex(8), "start_time": start + internal_s,
              "end_time": start + internal_s + quartz_s,
              "http": {"request": {"method": "POST", "url": "https://quartz-api.example/v1/report-person"},
                       "response": {"status": 200}},
              "metadata": {"service": "Quartz", "operation": "ReportPerson"}}
    if remote:
        quartz["namespace"] = "remote"
    return {
        "name": service, "id": _hex(8), "trace_id": trace_id,
        "start_time": start, "end_time": start + internal_s + quartz_s,
        "subsegments": [
            {"name": "InternalPipeline", "id": _hex(8), "start_time": start,
             "end_time": start + internal_s,
             "metadata": {"operations": {"MotionDetection": "1.6ms"}}},
            quartz,
        ],
    }


def _summaries(xr, expr: str) -> list[dict]:
    """Every summary matching expr over the last 15 minutes, all pages."""
    now = datetime.now(timezone.utc)
    kw = {"StartTime": now - timedelta(minutes=15), "EndTime": now + timedelta(minutes=1),
          "FilterExpression": expr}
    out = []
    while True:
        page = xr.get_trace_summaries(**kw)
        out.extend(page.get("TraceSummaries", []))
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a call that SUCCEEDS is the mismatch, named as such."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
