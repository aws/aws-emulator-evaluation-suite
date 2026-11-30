"""batch-get-frame-metric-data-batch-matching-no-samples-still-answered."""
from __future__ import annotations

import gzip
import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-frame-metric-data-batch-matching-no-samples-still-answered"
GROUP = "data-plane"
SERVICES = ["codeguruprofiler"]

_FIVE_MIN_MS = 300_000
_SEEN = "media.Transcoder.encode"
_NEVER_SEEN = "media.Transcoder.upload"
_RECORDED_STATE = "RUNNABLE"
_UNRECORDED_STATE = "NOT_A_STATE"


def _teardown(undo, *not_found: str):
    """Cleanup that tolerates only ``not_found`` codes and raises every other failure."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _aggregated_start(ctx, cgp, group: str) -> str:
    """The ``start`` of the first aggregated 5-minute profile GetProfile serves for ``group``."""
    left = ctx.time_left()
    _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 45.0))
    deadline = time.monotonic() + _budget_s
    pause = 1.0
    while True:
        try:
            resp = cgp.get_profile(profilingGroupName=group, period="PT5M", accept="application/json")
            blob = resp["profile"].read()
            if resp.get("contentEncoding") == "gzip":
                blob = gzip.decompress(blob)
            return json.loads(blob)["start"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"GetProfile served no aggregated profile in {_budget_s:.0f}s")
        # aggregation takes minutes; back off so the poll stays well under the call budget
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A frame-metric batch none of whose entries matches a recorded sample is still answered whole:
    an unsampled frame has no values, a sampled frame in an unrecorded thread state scores 0.
    """
    cgp = ctx.client("codeguruprofiler")
    group = ctx.unique_name("sim2real-behav-cgp-fnone-")
    cgp.create_profiling_group(profilingGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cgp.delete_profiling_group(profilingGroupName=group),
                  "ResourceNotFoundException")
    )
    cgp.configure_agent(profilingGroupName=group, fleetInstanceId=ctx.unique_name("sim2real-vm-"))

    stop_ms = (int(time.time() * 1000) // _FIVE_MIN_MS) * _FIVE_MIN_MS
    begin_ms = stop_ms - _FIVE_MIN_MS
    cgp.post_agent_profile(
        profilingGroupName=group,
        agentProfile=json.dumps({
            "start": begin_ms,
            "end": stop_ms,
            "callgraph": {
                "counts": {_RECORDED_STATE: 50},
                "children": {_SEEN: {"counts": {_RECORDED_STATE: 20}}},
            },
        }).encode(),
        contentType="application/json",
    )
    begin = datetime.fromtimestamp(begin_ms / 1000, tz=timezone.utc)
    started = _aggregated_start(ctx, cgp, group)
    assert started == begin.strftime("%Y-%m-%dT%H:%M:%S.000Z"), (
        f"expected the aggregate to start at the posted window, got {started!r}"
    )

    def _ask(entries):
        return cgp.batch_get_frame_metric_data(
            profilingGroupName=group, startTime=begin, endTime=begin + timedelta(minutes=5),
            targetResolution="PT5M", frameMetrics=entries,
        )

    def _entry(frame, state):
        return {"frameName": frame, "type": "AggregatedRelativeTotalTime", "threadStates": [state]}

    control = _ask([_entry(_SEEN, _RECORDED_STATE)])["frameMetricData"][0]["values"]
    assert control[0] is not None and abs(control[0] - 0.4) < 1e-9, (
        f"expected the sampled frame in its recorded state to score 20/50 = 0.4, got {control!r}"
    )

    requested = [_entry(_NEVER_SEEN, _RECORDED_STATE), _entry(_SEEN, _UNRECORDED_STATE)]
    answer = _ask(requested)
    assert answer["unprocessedEndTimes"] == {}, (
        f"expected no entry or step set aside as unprocessed, got {answer['unprocessedEndTimes']!r}"
    )
    stamps = [s["value"] for s in answer["endTimes"]]
    assert stamps and stamps[0] == begin, (
        f"expected the time steps to begin at the sampled window, got {[str(s) for s in stamps]!r}"
    )
    data = answer["frameMetricData"]
    assert [d["frameMetric"] for d in data] == requested, (
        f"expected both entries answered in request order, got {[d['frameMetric'] for d in data]!r}"
    )
    assert data[0]["values"] == [None] * len(stamps), (
        f"expected the frame never sampled to have no value at any step, got {data[0]['values']!r}"
    )
    unrecorded = data[1]["values"]
    assert len(unrecorded) == len(stamps) and unrecorded[0] == 0.0, (
        f"expected the sampled frame in an unrecorded state to score 0.0 at its step, got {unrecorded!r}"
    )
    assert unrecorded[1:] == [None] * (len(stamps) - 1), (
        f"expected no value at the steps with no profile, got {unrecorded!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
