"""put-trace-segments-batch-of-only-defective-documents-answers-each-by-id."""
from __future__ import annotations

import json
import secrets
import time

from behavioral_harness import tags

CHECK = "put-trace-segments-batch-of-only-defective-documents-answers-each-by-id"
GROUP = "trace-ingest-partial-batch"
SERVICES = ["xray"]


def _trace_id(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _stored_ids(xr, trace_ids: list[str]) -> list[str]:
    return sorted(t["Id"] for t in xr.batch_get_traces(TraceIds=trace_ids).get("Traces", []))


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_stored(ctx, xr, trace_ids: list[str]) -> float:
    """Seconds until every id in ``trace_ids`` reads back, bounded by the check's budget."""
    start = time.monotonic()
    timeout_s = _budget_s(ctx, 120.0, 60.0)
    deadline = start + timeout_s
    want = sorted(trace_ids)
    while True:
        got = _stored_ids(xr, trace_ids)
        if got == want:
            return time.monotonic() - start
        if time.monotonic() >= deadline:
            if timeout_s < 120.0:
                raise TimeoutError(
                    "accepted traces never read back: the run budget ended first; not graded"
                )
            raise AssertionError(f"accepted traces never read back: wanted {want!r}, got {got!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch in which every segment is defective still answers 200, listing each one under its own
    id with the defect's own code, and stores none; the corrected twins are then all accepted.
    """
    xr = ctx.client("xray")
    now = time.time()

    def base(name: str) -> dict:
        return {"id": secrets.token_hex(8), "name": name, "trace_id": _trace_id(now),
                "start_time": now - 2.0, "end_time": now - 1.0}

    no_start = base("ingest-no-start")
    no_end = base("ingest-no-end")
    short_id = base("ingest-short-id")
    no_name = base("ingest-no-name")
    defective = [
        {k: v for k, v in no_start.items() if k != "start_time"},
        {k: v for k, v in no_end.items() if k != "end_time"},
        dict(short_id, id=short_id["id"][:5]),
        {k: v for k, v in no_name.items() if k != "name"},
    ]
    expected = {
        no_start["id"]: "MissingStartTime",
        no_end["id"]: "MissingEndTime",
        short_id["id"][:5]: "InvalidId",
        no_name["id"]: "MissingName",
    }

    resp = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(d) for d in defective])
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"an all-refused batch must still be answered with 200, got {status!r}"
    entries = resp.get("UnprocessedTraceSegments", [])
    assert len(entries) == len(defective), (
        f"each of the {len(defective)} defective segments needs its own entry, got {entries!r}"
    )
    by_id = {e.get("Id"): (e.get("ErrorCode"), e.get("Message")) for e in entries}
    want = {sid: (code, f"Invalid segment. ErrorCode: {code}") for sid, code in expected.items()}
    assert by_id == want, f"refusals keyed by segment id were {by_id!r}, expected {want!r}"

    # Positive control: an intact segment sent next shows the ingest path is live, and how fast.
    control = base("ingest-control")
    ok = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(control)])
    assert ok.get("UnprocessedTraceSegments", []) == [], f"the control was refused: {ok!r}"
    latency = _wait_stored(ctx, xr, [control["trace_id"]])

    refused_traces = [no_start["trace_id"], no_end["trace_id"], short_id["trace_id"],
                      no_name["trace_id"]]
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    seen: set[str] = set()
    while True:
        seen.update(_stored_ids(xr, refused_traces))
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert seen == set(), f"refused segments were stored under trace(s) {sorted(seen)!r}"

    # Restore: the same segments with the one defect repaired are accepted and all read back.
    repaired = [no_start, no_end, short_id, no_name]
    again = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps(d) for d in repaired])
    assert again.get("UnprocessedTraceSegments", []) == [], (
        f"the repaired segments must all be accepted, got {again.get('UnprocessedTraceSegments')!r}"
    )
    _wait_stored(ctx, xr, refused_traces)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
