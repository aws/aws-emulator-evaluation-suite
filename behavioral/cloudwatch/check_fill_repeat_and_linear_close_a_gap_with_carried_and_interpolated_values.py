"""fill-repeat-and-linear-close-a-gap-with-carried-and-interpolated-values."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "fill-repeat-and-linear-close-a-gap-with-carried-and-interpolated-values"
GROUP = "metric-math"
SERVICES = ["cloudwatch"]

# Minute offsets that carry a datapoint; minutes 1 and 2 are the gap.
_EDGES = {0: 12.0, 3: 48.0}
_SPAN_MIN = 4


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """FILL(m, REPEAT) carries the last real value across a gap and FILL(m, LINEAR) interpolates it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    # A metric cannot be deleted, so each run writes to a namespace of its own.
    namespace = ctx.unique_name("Sim2RealFillGap")
    origin = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=15)
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": "Sparse", "Timestamp": origin + timedelta(minutes=m), "Value": v,
             "Unit": "Count"}
            for m, v in _EDGES.items()
        ],
    )
    window = {"StartTime": origin, "EndTime": origin + timedelta(minutes=_SPAN_MIN),
              "ScanBy": "TimestampAscending"}
    stat = {"Metric": {"Namespace": namespace, "MetricName": "Sparse"}, "Period": 60, "Stat": "Sum"}

    raw = _wait_for_points(ctx, cw, stat, window, len(_EDGES))
    assert raw == [_EDGES[m] for m in sorted(_EDGES)], f"raw series should hold only the edges, got {raw!r}"

    resp = cw.get_metric_data(
        MetricDataQueries=[
            {"Id": "sparse", "MetricStat": stat, "ReturnData": False},
            {"Id": "carried", "Expression": "FILL(sparse, REPEAT)"},
            {"Id": "straight", "Expression": "FILL(sparse, LINEAR)"},
        ],
        **window,
    )
    by_id = {r["Id"]: r for r in resp["MetricDataResults"]}
    assert sorted(by_id) == ["carried", "straight"], f"only the two expressions return data, got {sorted(by_id)!r}"

    expected_stamps = [origin + timedelta(minutes=m) for m in range(_SPAN_MIN)]
    first, last = min(_EDGES), max(_EDGES)
    step = (_EDGES[last] - _EDGES[first]) / (last - first)
    want = {
        "carried": [_EDGES[first]] * (last - first) + [_EDGES[last]],
        "straight": [_EDGES[first] + step * m for m in range(_SPAN_MIN)],
    }
    for qid, values in want.items():
        result = by_id[qid]
        assert result["StatusCode"] == "Complete", f"{qid}: expected Complete, got {result['StatusCode']!r}"
        assert result["Timestamps"] == expected_stamps, (
            f"{qid}: expected one point per minute of the window, got {result['Timestamps']!r}"
        )
        got = [round(v, 6) for v in result["Values"]]
        assert got == values, f"{qid}: expected {values!r}, got {got!r}"


def _wait_for_points(ctx, cw, stat, window, count):
    """Poll the raw series until it shows ``count`` datapoints; raise when time runs out."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(180.0, left - 30)
    seen = None
    while time.monotonic() < deadline:
        resp = cw.get_metric_data(
            MetricDataQueries=[{"Id": "raw", "MetricStat": stat, "ReturnData": True}], **window
        )
        seen = resp["MetricDataResults"][0]["Values"]
        if len(seen) >= count:
            return seen
        time.sleep(2)
    raise AssertionError(f"published datapoints never became readable; last read {seen!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
