"""remote-namespace-marks-the-quartz-root-cause-remote-and-infers-its-service."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "remote-namespace-marks-the-quartz-root-cause-remote-and-infers-its-service"
GROUP = "trace-data"
SERVICES = ["xray"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """For two identical 2 s + 19 s frames, the root cause ends at QuartzAPI with coverage 19/21;
    only the twin with `namespace: remote` marks it Remote, lists a remote QuartzAPI service id
    and adds an inferred QuartzAPI root-cause service.
    """
    xr = ctx.client("xray")
    plain_svc = ctx.unique_name("sim2real-flint-motion-")
    remote_svc = ctx.unique_name("sim2real-flint-remote-")
    plain, remote = _trace_id(), _trace_id()
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(plain_svc, plain, internal_s=2.0, quartz_s=19.0)),
        json.dumps(_frame(remote_svc, remote, internal_s=2.0, quartz_s=19.0, remote=True))])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    def one(service, tid):
        got = _poll(lambda: _summaries(xr, f'service("{service}")'),
                    lambda s: any(t["Id"] == tid and t.get("ResponseTimeRootCauses") for t in s),
                    description=f"trace {tid} summarised with its root causes")
        hits = [t for t in got if t["Id"] == tid]
        assert len(hits) == 1, f"expected one summary for {tid!r}, got {hits!r}"
        return hits[0]

    p, r = one(plain_svc, plain), one(remote_svc, remote)
    for label, s, service in (("plain", p, plain_svc), ("remote", r, remote_svc)):
        path = s["ResponseTimeRootCauses"][0]["Services"][0]["EntityPath"]
        assert [e["Name"] for e in path] == [service, "QuartzAPI"], (
            f"the {label} frame's root cause should run {service} -> QuartzAPI, it reads {path!r}"
        )
        assert abs(path[-1]["Coverage"] - 19.0 / 21.0) < 0.001, (
            f"QuartzAPI should explain 19/21 of the {label} frame, coverage {path[-1]['Coverage']!r}"
        )
    p_last = p["ResponseTimeRootCauses"][0]["Services"][0]["EntityPath"][-1]
    r_last = r["ResponseTimeRootCauses"][0]["Services"][0]["EntityPath"][-1]
    assert (p_last["Remote"], r_last["Remote"]) == (False, True), (
        f"QuartzAPI should be Remote only with namespace=remote: plain {p_last!r}, remote {r_last!r}"
    )
    p_ids = sorted((i["Name"], i.get("Type") or "") for i in p["ServiceIds"])
    r_ids = sorted((i["Name"], i.get("Type") or "") for i in r["ServiceIds"])
    assert ("QuartzAPI", "remote") not in p_ids and ("QuartzAPI", "remote") in r_ids, (
        f"only the remote twin should list a remote QuartzAPI service: plain {p_ids!r}, remote {r_ids!r}"
    )
    inferred = [(sv["Name"], sv.get("Inferred")) for sv in r["ResponseTimeRootCauses"][0]["Services"]]
    assert ("QuartzAPI", True) in inferred and len(p["ResponseTimeRootCauses"][0]["Services"]) == 1, (
        f"the remote twin should add an inferred QuartzAPI root-cause service ({inferred!r}); the "
        f"plain frame should name only its own ({p['ResponseTimeRootCauses'][0]['Services']!r})"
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


def _error_code(fn) -> str:
    """The error code fn() raises; a call that SUCCEEDS is the mismatch, named as such."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
