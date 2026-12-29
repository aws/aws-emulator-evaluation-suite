"""batch-get-frame-metric-data-duplicate-entries-answered-once."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-frame-metric-data-duplicate-entries-answered-once"
GROUP = "data-plane"
SERVICES = ["codeguruprofiler"]

_BUCKET_MS = 5 * 60 * 1000
_TOTALS = {"RUNNABLE": 40, "WALL_TIME": 25}
_HOT_FRAME = "ledger.Posting.apply"
_HOT_COUNTS = {"RUNNABLE": 10, "WALL_TIME": 5}
_COLD_FRAME = "ledger.Posting.archive"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _run


def _sample_window() -> tuple[int, int]:
    """A sample window inside one 5-minute bucket that the service still accepts as recent."""
    now_ms = int(time.time() * 1000)
    bucket = (now_ms // _BUCKET_MS) * _BUCKET_MS
    if now_ms - bucket >= 20_000:
        return bucket, now_ms
    # too close to the bucket edge: report the whole previous bucket, still under 10 minutes old
    return bucket - _BUCKET_MS, bucket


def _wait_for_aggregate(ctx, cgp, group: str) -> None:
    """Poll GetProfile until a 5-minute aggregate exists; the service builds it minutes later."""
    left = ctx.time_left()
    _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 60.0))
    deadline = time.monotonic() + _budget_s
    pause = 1.0
    while True:
        try:
            cgp.get_profile(profilingGroupName=group, period="PT5M", accept="application/json")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no aggregated profile for {group!r} after {_budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _entry(frame: str, state: str) -> dict:
    return {"frameName": frame, "type": "AggregatedRelativeTotalTime", "threadStates": [state]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A frame-metric batch that repeats entries is answered once per distinct entry, in the order
    each first appears, every answer carrying its own frame's share and no step left unprocessed.
    """
    cgp = ctx.client("codeguruprofiler")
    group = ctx.unique_name("sim2real-behav-cgp-fdup-")
    cgp.create_profiling_group(profilingGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: cgp.delete_profiling_group(profilingGroupName=g),
                  "ResourceNotFoundException")
    )
    cgp.configure_agent(profilingGroupName=group, fleetInstanceId=ctx.unique_name("sim2real-node-"))

    start_ms, end_ms = _sample_window()
    profile = {
        "start": start_ms,
        "end": end_ms,
        "callgraph": {"counts": _TOTALS, "children": {_HOT_FRAME: {"counts": _HOT_COUNTS}}},
    }
    cgp.post_agent_profile(
        profilingGroupName=group,
        agentProfile=json.dumps(profile).encode(),
        contentType="application/json",
    )
    _wait_for_aggregate(ctx, cgp, group)

    bucket = datetime.fromtimestamp((start_ms // _BUCKET_MS) * _BUCKET_MS / 1000, tz=timezone.utc)
    runnable = _entry(_HOT_FRAME, "RUNNABLE")
    wall = _entry(_HOT_FRAME, "WALL_TIME")
    cold = _entry(_COLD_FRAME, "RUNNABLE")
    answer = cgp.batch_get_frame_metric_data(
        profilingGroupName=group,
        startTime=bucket - timedelta(minutes=10),
        endTime=bucket + timedelta(minutes=10),
        targetResolution="PT5M",
        frameMetrics=[wall, runnable, wall, cold, runnable],
    )

    assert answer["unprocessedEndTimes"] == {}, (
        f"expected no unprocessed step, got {answer['unprocessedEndTimes']!r}"
    )
    steps = [s["value"] for s in answer["endTimes"]]
    assert bucket in steps, f"expected a step at {bucket.isoformat()}, got {[str(s) for s in steps]!r}"
    at = steps.index(bucket)
    data = answer["frameMetricData"]
    answered = [d["frameMetric"] for d in data]
    assert answered == [wall, runnable, cold], (
        f"expected one answer per distinct entry in first-seen order, got {answered!r}"
    )
    for datum, share in zip(data, (
        _HOT_COUNTS["WALL_TIME"] / _TOTALS["WALL_TIME"],
        _HOT_COUNTS["RUNNABLE"] / _TOTALS["RUNNABLE"],
        None,
    )):
        values = datum["values"]
        label = f"{datum['frameMetric']['frameName']} {datum['frameMetric']['threadStates']}"
        assert len(values) == len(steps), f"expected {len(steps)} values for {label}, got {values!r}"
        if share is None:
            assert values == [None] * len(steps), f"expected no value for {label}, got {values!r}"
            continue
        assert values[at] is not None and abs(values[at] - share) < 1e-9, (
            f"expected {label} to score {share} at the sampled step, got {values!r}"
        )
        assert [v for i, v in enumerate(values) if i != at] == [None] * (len(steps) - 1), (
            f"expected {label} to have no value outside the sampled step, got {values!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
