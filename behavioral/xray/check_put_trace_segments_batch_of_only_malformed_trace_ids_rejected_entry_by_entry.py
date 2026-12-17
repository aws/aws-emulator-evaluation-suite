"""put-trace-segments-batch-of-only-malformed-trace-ids-rejected-entry-by-entry."""
from __future__ import annotations

import json
import secrets
import time

from behavioral_harness import tags

CHECK = "put-trace-segments-batch-of-only-malformed-trace-ids-rejected-entry-by-entry"
GROUP = "trace-ingest-partial-batch"
SERVICES = ["xray"]


def _doc(trace_id, seg_id: str, now: float) -> str:
    return json.dumps({"name": "inventory-svc", "id": seg_id, "trace_id": trace_id,
                       "start_time": now - 6.0, "end_time": now - 5.5})


def _await_traces(ctx, xr, want: dict) -> None:
    """Poll BatchGetTraces until it answers exactly ``want`` (trace id -> segment ids)."""
    left = ctx.time_left()
    limit = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    began = time.monotonic()
    got: dict = {}
    while time.monotonic() - began < limit:
        traces = xr.batch_get_traces(TraceIds=sorted(want)).get("Traces", [])
        got = {t["Id"]: sorted(s["Id"] for s in t.get("Segments", [])) for t in traces}
        if got == want:
            return
        time.sleep(2)
    raise AssertionError(f"BatchGetTraces never answered {want!r}; last answer {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch whose every segment carries a malformed trace_id is answered 200 with one refusal per
    segment under its own id: InvalidTraceId for a bad form, MissingTraceId for a non-string value.
    """
    xr = ctx.client("xray")
    now = time.time()
    stamp = "%08x" % int(now)
    rand_upper, rand_flat, rand_v2 = (secrets.token_hex(12) for _ in range(3))
    seg = {k: secrets.token_hex(8) for k in ("upper", "flat", "v2", "number")}

    sent = [
        _doc(f"1-{stamp}-{rand_upper}".upper(), seg["upper"], now),
        _doc(f"1{stamp}{rand_flat}", seg["flat"], now),
        _doc(f"2-{stamp}-{rand_v2}", seg["v2"], now),
        _doc(int(stamp, 16), seg["number"], now),
    ]
    resp = xr.put_trace_segments(TraceSegmentDocuments=sent)
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch refused in full is still answered 200, got {status!r}"
    entries = resp.get("UnprocessedTraceSegments", [])
    assert len(entries) == len(sent), f"one refusal per sent segment expected, got {entries!r}"
    by_id = {e.get("Id"): (e.get("ErrorCode"), e.get("Message")) for e in entries}
    expected = {seg[k]: ("InvalidTraceId", "Invalid segment. ErrorCode: InvalidTraceId")
                for k in ("upper", "flat", "v2")}
    expected[seg["number"]] = ("MissingTraceId", "Invalid segment. ErrorCode: MissingTraceId")
    assert by_id == expected, f"refusals by segment id were {by_id!r}, expected {expected!r}"

    # Corrected twins land on the very traces the refused forms spelled, under new segment ids;
    # each trace then holds its twin alone, so no refused segment was stored there.
    twins = {
        f"1-{stamp}-{rand_upper}": secrets.token_hex(8),
        f"1-{stamp}-{rand_flat}": secrets.token_hex(8),
        f"1-{stamp}-{rand_v2}": secrets.token_hex(8),
        f"1-{stamp}-{secrets.token_hex(12)}": secrets.token_hex(8),
    }
    fixed = xr.put_trace_segments(
        TraceSegmentDocuments=[_doc(tid, sid, now) for tid, sid in twins.items()]
    )
    assert fixed.get("UnprocessedTraceSegments", []) == [], (
        f"well-formed trace ids were refused: {fixed.get('UnprocessedTraceSegments')!r}"
    )
    _await_traces(ctx, xr, {tid: [sid] for tid, sid in twins.items()})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
