"""subsegment-without-remote-namespace-adds-no-downstream-node-to-the-trace-graph."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "subsegment-without-remote-namespace-adds-no-downstream-node-to-the-trace-graph"
GROUP = "trace-topology"
SERVICES = ["xray"]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A downstream-call subsegment with an http block but no `namespace: remote` adds no node:
    GetTraceGraph holds only the service and its client, with no edge, while a twin frame WITH
    `namespace: remote` yields a remote QuartzAPI node and an edge carrying the call's 19 s."""
    xr = ctx.client("xray")
    plain_svc = ctx.unique_name("sim2real-flint-motion-")
    remote_svc = ctx.unique_name("sim2real-flint-remote-")
    plain, remote = _trace_id(), _trace_id()
    put = xr.put_trace_segments(TraceSegmentDocuments=[
        json.dumps(_frame(plain_svc, plain, internal_s=2.0, quartz_s=19.0)),
        json.dumps(_frame(remote_svc, remote, internal_s=2.0, quartz_s=19.0, remote=True))])
    assert put["UnprocessedTraceSegments"] == [], f"segments were not accepted: {put!r}"

    def graph(tid):
        """The trace's graph keyed by (name, type); {} while the trace is not yet indexed -- real
        AWS answers InvalidRequestException 'Trace id not found' until it is."""
        from botocore.exceptions import ClientError

        try:
            services = xr.get_trace_graph(TraceIds=[tid])["Services"]
        except ClientError as exc:
            if "not found" not in exc.response["Error"].get("Message", ""):
                raise
            return {}
        return {(s.get("Name"), s.get("Type")): s for s in services}

    # The remote twin's graph must be complete before the plain frame's absence is read.
    ctrl = _poll(lambda: graph(remote), lambda g: ("QuartzAPI", "remote") in g,
                 description="the remote twin's graph showing its QuartzAPI node")
    root = ctrl.get((remote_svc, None)) or {}
    to = {e["ReferenceId"] for e in root.get("Edges", [])}
    node = ctrl[("QuartzAPI", "remote")]
    assert node["ReferenceId"] in to, (
        f"the remote twin's service should have an edge to its QuartzAPI node, edges {root.get('Edges')!r}"
    )
    edge = next(e for e in root["Edges"] if e["ReferenceId"] == node["ReferenceId"])
    assert abs(edge["SummaryStatistics"]["TotalResponseTime"] - 19.0) < 0.01, (
        f"the edge to QuartzAPI should carry the call's 19 s, it reads {edge['SummaryStatistics']!r}"
    )

    got = _poll(lambda: graph(plain), lambda g: (plain_svc, None) in g,
                description="the plain frame's graph showing its own service")
    assert sorted(got, key=str) == sorted([(plain_svc, None), (plain_svc, "client")], key=str), (
        f"without namespace=remote the graph should hold only the service and its client, got "
        f"{sorted(got, key=str)!r}"
    )
    assert got[(plain_svc, None)].get("Edges") == [], (
        f"the plain service should have no downstream edge, it has {got[(plain_svc, None)]['Edges']!r}"
    )


_POLL_DEADLINE_S = 180.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _hex(n: int) -> str:
    return os.urandom(n).hex()


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{_hex(12)}"


def _frame(service: str, trace_id: str, internal_s: float, quartz_s: float, *,
           remote: bool = False) -> dict:
    """The scenario's per-frame trace: a root segment, the InternalPipeline subsegment, then the
    QuartzAPI subsegment for the downstream ReportPerson call -- the shape the estate's ECS task
    publishes. `remote` adds `namespace: remote`, which the scenario's publisher does NOT set."""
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
