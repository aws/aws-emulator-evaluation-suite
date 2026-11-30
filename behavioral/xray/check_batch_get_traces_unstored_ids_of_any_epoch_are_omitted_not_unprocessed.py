"""batch-get-traces-unstored-ids-of-any-epoch-are-omitted-not-unprocessed."""
from __future__ import annotations

import json
import secrets
import time

from behavioral_harness import tags

CHECK = "batch-get-traces-unstored-ids-of-any-epoch-are-omitted-not-unprocessed"
GROUP = "trace-read-partial-batch"
SERVICES = ["xray"]

_DAY = 86400


def _id_at(epoch: int) -> str:
    return f"1-{epoch:08x}-{secrets.token_hex(12)}"


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Well-formed trace ids nothing was stored under, whatever epoch they encode, are left out of
    Traces and never listed as UnprocessedTraceIds; storing one makes exactly that one appear.
    """
    xr = ctx.client("xray")
    now = int(time.time())
    current = _id_at(now)
    batch = [_id_at(0), _id_at(now - 40 * _DAY), current, _id_at(now + _DAY), _id_at(0xFFFFFFFF)]

    empty = xr.batch_get_traces(TraceIds=batch)
    assert empty["ResponseMetadata"]["HTTPStatusCode"] == 200, empty
    assert empty.get("Traces", []) == [], f"no trace was stored, yet got {empty.get('Traces')!r}"
    assert empty.get("UnprocessedTraceIds", []) == [], (
        f"unstored ids are omitted, not unprocessed; got {empty.get('UnprocessedTraceIds')!r}"
    )

    seg_id = secrets.token_hex(8)
    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps({
        "id": seg_id, "name": "epoch-span", "trace_id": current,
        "start_time": now - 1.5, "end_time": now - 1.0,
    })])
    assert put.get("UnprocessedTraceSegments", []) == [], f"the segment was refused: {put!r}"

    timeout_s = _budget_s(ctx, 120.0, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        after = xr.batch_get_traces(TraceIds=batch)
        if after.get("Traces"):
            break
        if time.monotonic() >= deadline:
            if timeout_s < 120.0:
                raise TimeoutError(
                    "the stored trace never read back in the same batch: "
                    "the run budget ended first; not graded"
                )
            raise AssertionError(f"the stored trace never read back in the same batch: {after!r}")
        time.sleep(2.0)
    returned = [(t["Id"], [s["Id"] for s in t.get("Segments", [])]) for t in after["Traces"]]
    assert returned == [(current, [seg_id])], (
        f"only the stored trace with its one segment may come back, got {returned!r}"
    )
    assert after.get("UnprocessedTraceIds", []) == [], (
        f"the unstored siblings must still be omitted, got {after.get('UnprocessedTraceIds')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
