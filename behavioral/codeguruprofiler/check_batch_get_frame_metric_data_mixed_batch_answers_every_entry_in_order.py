"""batch-get-frame-metric-data-mixed-batch-answers-every-entry-in-order."""
from __future__ import annotations

import gzip
import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-frame-metric-data-mixed-batch-answers-every-entry-in-order"
GROUP = "data-plane"
SERVICES = ["codeguruprofiler"]

_STEP_MS = 5 * 60 * 1000
# each frame's counts differ per thread state, so a share read from the wrong state differs too
_ROOT_SAMPLES = {"RUNNABLE": 100, "WALL_TIME": 200}
_OUTER_SAMPLES = {"RUNNABLE": 80, "WALL_TIME": 50}
_INNER_SAMPLES = {"RUNNABLE": 10, "WALL_TIME": 30}
_OUTER = "shop.Checkout.handle"
_INNER = "shop.Checkout.priceCart"
_UNSEEN = "shop.Inventory.reserve"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_aggregate(ctx, cgp, group: str) -> dict:
    """The aggregated 5-minute profile, polled until the service has built it from posted samples."""
    left = ctx.time_left()
    _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 45.0))
    deadline = time.monotonic() + _budget_s
    pause = 1.0
    while True:
        try:
            got = cgp.get_profile(profilingGroupName=group, period="PT5M", accept="application/json")
            raw = got["profile"].read()
            if got.get("contentEncoding") == "gzip":
                raw = gzip.decompress(raw)
            return json.loads(raw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"GetProfile found no aggregated profile within {_budget_s:.0f}s")
        # aggregation takes minutes; back off so the poll stays well under the call budget
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _metric(frame: str, state: str) -> dict:
    return {"frameName": frame, "type": "AggregatedRelativeTotalTime", "threadStates": [state]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A frame-metric batch mixing sampled and unsampled frames answers every entry in request order,
    each value the frame's share of the window's samples in the thread state that entry names,
    and leaves no step unprocessed.
    """
    cgp = ctx.client("codeguruprofiler")
    group = ctx.unique_name("sim2real-behav-cgp-fmix-")
    cgp.create_profiling_group(profilingGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cgp.delete_profiling_group(profilingGroupName=group),
                  "ResourceNotFoundException")
    )
    cgp.configure_agent(profilingGroupName=group, fleetInstanceId=ctx.unique_name("sim2real-host-"))

    window_end_ms = (int(time.time() * 1000) // _STEP_MS) * _STEP_MS
    window_start_ms = window_end_ms - _STEP_MS
    sampled = {
        "start": window_start_ms,
        "end": window_end_ms,
        "callgraph": {
            "counts": _ROOT_SAMPLES,
            "children": {
                _OUTER: {
                    "counts": _OUTER_SAMPLES,
                    "children": {_INNER: {"counts": _INNER_SAMPLES}},
                }
            },
        },
    }
    cgp.post_agent_profile(
        profilingGroupName=group,
        agentProfile=json.dumps(sampled).encode(),
        contentType="application/json",
    )
    aggregate = _await_aggregate(ctx, cgp, group)
    window_start = datetime.fromtimestamp(window_start_ms / 1000, tz=timezone.utc)
    assert aggregate["start"] == window_start.strftime("%Y-%m-%dT%H:%M:%S.000Z"), (
        f"expected the aggregated profile to cover the posted window, got start {aggregate['start']!r}"
    )

    requested = [
        _metric(_OUTER, "RUNNABLE"),
        _metric(_UNSEEN, "RUNNABLE"),
        _metric(_INNER, "WALL_TIME"),
    ]
    answer = cgp.batch_get_frame_metric_data(
        profilingGroupName=group,
        startTime=window_start - timedelta(minutes=10),
        endTime=window_start + timedelta(minutes=10),
        targetResolution="PT5M",
        frameMetrics=requested,
    )

    assert answer["resolution"] == "PT5M", f"expected resolution PT5M, got {answer['resolution']!r}"
    assert answer["unprocessedEndTimes"] == {}, (
        f"expected no unprocessed step for a fully aggregated window, got {answer['unprocessedEndTimes']!r}"
    )
    steps = [s["value"] for s in answer["endTimes"]]
    gaps = {(b - a).total_seconds() for a, b in zip(steps, steps[1:])}
    assert len(steps) == 5 and gaps == {300.0}, (
        f"expected 5 time steps 300 s apart over a 20-minute range, got {[str(s) for s in steps]!r}"
    )
    assert window_start in steps, (
        f"expected a time step stamped {window_start.isoformat()}, got {[str(s) for s in steps]!r}"
    )
    at = steps.index(window_start)

    data = answer["frameMetricData"]
    assert [d["frameMetric"] for d in data] == requested, (
        f"expected one answer per requested entry in request order, got {[d['frameMetric'] for d in data]!r}"
    )
    for datum in data:
        assert len(datum["values"]) == len(steps), (
            f"expected {len(steps)} values for {datum['frameMetric']['frameName']!r}, "
            f"got {datum['values']!r}"
        )

    def _only_at(values, expected, label):
        others = [v for i, v in enumerate(values) if i != at]
        assert values[at] is not None and abs(values[at] - expected) < 1e-9, (
            f"expected {label} to be {expected} at the sampled step, got {values[at]!r}"
        )
        assert others == [None] * (len(values) - 1), (
            f"expected {label} to have no value at the unsampled steps, got {values!r}"
        )

    _only_at(data[0]["values"], _OUTER_SAMPLES["RUNNABLE"] / _ROOT_SAMPLES["RUNNABLE"], f"{_OUTER} RUNNABLE")
    _only_at(data[2]["values"], _INNER_SAMPLES["WALL_TIME"] / _ROOT_SAMPLES["WALL_TIME"], f"{_INNER} WALL_TIME")
    assert data[1]["values"] == [None] * len(steps), (
        f"expected the frame never sampled to carry no value at any step, got {data[1]['values']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
