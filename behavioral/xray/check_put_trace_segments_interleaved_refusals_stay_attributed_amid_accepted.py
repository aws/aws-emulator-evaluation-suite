"""put-trace-segments-interleaved-refusals-stay-attributed-amid-accepted."""
from __future__ import annotations

import json
import secrets
import time

from behavioral_harness import tags

CHECK = "put-trace-segments-interleaved-refusals-stay-attributed-amid-accepted"
GROUP = "trace-ingest-partial-batch"
SERVICES = ["xray"]


def _new_trace(epoch: float) -> str:
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _found(xr, trace_ids: list[str]) -> list[str]:
    return sorted(t["Id"] for t in xr.batch_get_traces(TraceIds=trace_ids).get("Traces", []))


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Refused segments between accepted ones are reported by their own ids, a JSON value that is not
    an object as an id-less ParseError entity, and only the accepted segments' traces are stored.
    """
    xr = ctx.client("xray")
    now = time.time()

    def segment(name: str) -> dict:
        return {"id": secrets.token_hex(8), "name": name, "trace_id": _new_trace(now),
                "start_time": now - 3.0, "end_time": now - 2.5}

    accepted = [segment("orders-api"), segment("billing-api"), segment("ledger-api")]
    open_ended = segment("open-ended")
    del open_ended["end_time"]
    anonymous = segment("anonymous")
    anonymous_trace = anonymous["trace_id"]
    del anonymous["id"]

    docs = [
        json.dumps(accepted[0]),
        json.dumps(open_ended),
        json.dumps(accepted[1]),
        json.dumps([]),
        json.dumps(anonymous),
        json.dumps(accepted[2]),
    ]
    resp = xr.put_trace_segments(TraceSegmentDocuments=docs)
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a partly refused batch must be answered with 200, got {status!r}"
    entries = resp.get("UnprocessedTraceSegments", [])
    assert len(entries) == 3, f"exactly the three refused documents need entries, got {entries!r}"

    with_id = {e["Id"]: (e.get("ErrorCode"), e.get("Message")) for e in entries if "Id" in e}
    assert with_id == {
        open_ended["id"]: ("MissingEndTime", "Invalid segment. ErrorCode: MissingEndTime"),
    }, f"the refusal that carries an id must name the open-ended segment, got {with_id!r}"
    without_id = sorted((e.get("ErrorCode"), e.get("Message")) for e in entries if "Id" not in e)
    assert len(without_id) == 2, f"two refusals carry no id, got {without_id!r}"
    assert without_id[0] == ("MissingId", "Invalid segment. ErrorCode: MissingId"), (
        f"the segment without an id must be refused as MissingId, got {without_id[0]!r}"
    )
    assert without_id[1] == ("ParseError", "Invalid entity. ErrorCode: ParseError"), (
        f"the non-object document must be refused as a ParseError entity, got {without_id[1]!r}"
    )
    accepted_ids = {s["id"] for s in accepted}
    leaked = sorted(accepted_ids & {e.get("Id") for e in entries})
    assert leaked == [], f"accepted segment id(s) {leaked!r} were reported as refused"

    want = sorted(s["trace_id"] for s in accepted)
    timeout_s = _budget_s(ctx, 120.0, 60.0)
    deadline = time.monotonic() + timeout_s
    start = time.monotonic()
    while True:
        got = _found(xr, want)
        if got == want:
            latency = time.monotonic() - start
            break
        if time.monotonic() >= deadline:
            if timeout_s < 120.0:
                raise TimeoutError(
                    "accepted traces did not all read back: the run budget ended first; not graded"
                )
            raise AssertionError(f"accepted traces did not all read back: {got!r} of {want!r}")
        time.sleep(2.0)

    stored = xr.batch_get_traces(TraceIds=want).get("Traces", [])
    segment_ids = sorted(seg["Id"] for t in stored for seg in t.get("Segments", []))
    assert segment_ids == sorted(accepted_ids), (
        f"the stored traces must hold exactly the accepted segments, got {segment_ids!r}"
    )
    # Held over a window sized from how long the accepted siblings took to appear.
    window_end = time.monotonic() + max(10.0, 3.0 * latency)
    refused: set[str] = set()
    while True:
        refused.update(_found(xr, [open_ended["trace_id"], anonymous_trace]))
        if time.monotonic() >= window_end:
            break
        time.sleep(2.0)
    assert refused == set(), f"refused segments were stored under trace(s) {sorted(refused)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
