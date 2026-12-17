"""remove-empty-drops-the-unpublished-series-and-slice-skips-the-top-sorted-one."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "remove-empty-drops-the-unpublished-series-and-slice-skips-the-top-sorted-one"
GROUP = "metric-math"
SERVICES = ["cloudwatch"]

# Per-minute values for each published metric; "Silent" is queried but never written.
_SERIES = {"Small": [3.0, 5.0, 7.0], "Large": [50.0]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """REMOVE_EMPTY keeps only series with datapoints; SLICE(SORT(..., SUM, DESC), 1) drops the top one.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2RealArrayMath")
    origin = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=15)
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": name, "Timestamp": origin + timedelta(minutes=i), "Value": v}
            for name, values in _SERIES.items()
            for i, v in enumerate(values)
        ],
    )
    window = {"StartTime": origin, "EndTime": origin + timedelta(minutes=3),
              "ScanBy": "TimestampAscending"}

    def stat(name):
        return {"Metric": {"Namespace": namespace, "MetricName": name}, "Period": 60, "Stat": "Sum"}

    inputs = [
        {"Id": "small", "MetricStat": stat("Small"), "ReturnData": False},
        {"Id": "large", "MetricStat": stat("Large"), "ReturnData": False},
        {"Id": "silent", "MetricStat": stat("Silent"), "ReturnData": False},
    ]
    _wait_until_readable(ctx, cw, inputs, window)

    resp = cw.get_metric_data(
        MetricDataQueries=inputs + [
            {"Id": "everything", "Expression": "METRICS()"},
            {"Id": "nonempty", "Expression": "REMOVE_EMPTY(METRICS())"},
            {"Id": "rest", "Expression": "SLICE(SORT(REMOVE_EMPTY(METRICS()), SUM, DESC), 1)"},
        ],
        **window,
    )
    grouped: dict[str, list[list[float]]] = {}
    for r in resp["MetricDataResults"]:
        assert r["StatusCode"] == "Complete", f"{r['Id']}: expected Complete, got {r['StatusCode']!r}"
        grouped.setdefault(r["Id"], []).append(r["Values"])

    published = sorted(_SERIES.values())
    assert sorted(grouped) == ["everything", "nonempty", "rest"], f"expression ids returned: {sorted(grouped)!r}"
    assert sorted(grouped["everything"]) == sorted(published + [[]]), (
        f"METRICS() should return all three series, the unpublished one empty; got {grouped['everything']!r}"
    )
    assert sorted(grouped["nonempty"]) == published, (
        f"REMOVE_EMPTY should keep exactly the two published series, got {grouped['nonempty']!r}"
    )
    lowest = min(_SERIES.values(), key=sum)
    assert grouped["rest"] == [lowest], (
        f"slicing off the highest-sum series should leave only {lowest!r}, got {grouped['rest']!r}"
    )


def _wait_until_readable(ctx, cw, inputs, window):
    """Poll each published input until it shows all of its datapoints; raise when time runs out."""
    probes = [dict(q, ReturnData=True) for q in inputs if q["Id"] != "silent"]
    want = {"small": len(_SERIES["Small"]), "large": len(_SERIES["Large"])}
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(180.0, left - 30)
    counts = {}
    while time.monotonic() < deadline:
        resp = cw.get_metric_data(MetricDataQueries=probes, **window)
        counts = {r["Id"]: len(r["Values"]) for r in resp["MetricDataResults"]}
        if counts == want:
            return
        time.sleep(2)
    raise AssertionError(f"published datapoints never became readable; counts {counts!r}, want {want!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
