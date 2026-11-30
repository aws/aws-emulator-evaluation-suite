"""batch-get-traces-returns-every-requested-trace-in-one-page-without-next-token."""
from __future__ import annotations

import json
import secrets
import time

from behavioral_harness import tags

CHECK = "batch-get-traces-returns-every-requested-trace-in-one-page-without-next-token"
GROUP = "trace-pagination"
SERVICES = ["xray"]

_TRACES = 5  # the most trace ids one BatchGetTraces request accepts
_SEGMENTS_PER_TRACE = 4
_PAYLOAD_BYTES = 12_000  # metadata per segment, so the answer is several hundred KB


def _trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _read_all(xr, trace_ids: list) -> tuple:
    """One BatchGetTraces call: ({trace id: [segment ids]}, every trace id listed, NextToken)."""
    resp = xr.batch_get_traces(TraceIds=trace_ids)
    listed = [t["Id"] for t in resp["Traces"]]
    by_trace = {t["Id"]: [s["Id"] for s in t["Segments"]] for t in resp["Traces"]}
    return by_trace, listed, resp.get("NextToken"), resp.get("UnprocessedTraceIds")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetTraces answers five large traces in a single page with no NextToken: every
    requested trace once, each with exactly the segments written to it, none repeated or lost.
    """
    xr = ctx.client("xray")
    service = ctx.unique_name("sim2real-onepage-")
    now = time.time()
    written: dict = {}
    for t in range(_TRACES):
        trace_id = _trace_id(now)
        docs = []
        for s in range(_SEGMENTS_PER_TRACE):
            seg_id = secrets.token_hex(8)
            written.setdefault(trace_id, []).append(seg_id)
            start = now - 30.0 + t + s * 0.1
            docs.append(json.dumps({
                "id": seg_id,
                "name": service,
                "trace_id": trace_id,
                "start_time": start,
                "end_time": start + 0.05,
                "metadata": {"payload": {"fill": "x" * _PAYLOAD_BYTES, "position": [t, s]}},
            }))
        put = xr.put_trace_segments(TraceSegmentDocuments=docs)
        assert put["UnprocessedTraceSegments"] == [], (
            f"every segment of trace {t} must be accepted: {put['UnprocessedTraceSegments']!r}"
        )
    assert len(written) == _TRACES, f"the trace ids must be distinct: {sorted(written)!r}"
    trace_ids = list(written)

    def complete(answer) -> bool:
        by_trace = answer[0]
        return all(set(by_trace.get(t, [])) >= set(segs) for t, segs in written.items())

    budget = min(240.0, max(30.0, (ctx.time_left() or 300.0) - 40.0))
    by_trace, listed, token, unprocessed = _wait_for(
        lambda: _read_all(xr, trace_ids), complete, budget_s=budget,
        what="every written segment appearing in BatchGetTraces",
    )

    assert token is None, (
        f"an answer holding every requested trace must carry no NextToken; it carried a token of "
        f"{len(token)} characters"
    )
    assert sorted(listed) == sorted(trace_ids), (
        f"each of the {_TRACES} requested traces must be listed exactly once; listed {listed!r}"
    )
    for trace_id, segs in written.items():
        got = by_trace[trace_id]
        assert sorted(got) == sorted(segs), (
            f"trace {trace_id} must hold exactly its {len(segs)} written segments with none "
            f"repeated; expected {sorted(segs)!r}, got {sorted(got)!r}"
        )
    assert not unprocessed, f"no requested trace may be left unprocessed: {unprocessed!r}"

    # The answer is stable: a second read returns the same traces and segments, again in one page.
    again, listed_again, token_again, _ = _read_all(xr, trace_ids)
    assert token_again is None and sorted(listed_again) == sorted(trace_ids), (
        f"a repeated read must again list every trace once in one page; listed {listed_again!r}, "
        f"NextToken present: {token_again is not None}"
    )
    assert {k: sorted(v) for k, v in again.items()} == {k: sorted(v) for k, v in by_trace.items()}, (
        f"a repeated read must return the same segments per trace; first {by_trace!r}, "
        f"then {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
