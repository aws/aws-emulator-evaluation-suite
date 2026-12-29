"""get-metric-data-omitted-scan-by-returns-newest-first."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-omitted-scan-by-returns-newest-first"
GROUP = "ordering"
SERVICES = ["cloudwatch"]

_VALUES = (11.0, 22.0, 33.0, 44.0)
_PAGE = 2


def _wait_for(read, ready, ctx, what: str):
    """Call ``read()`` until ``ready(result)``; raise naming ``what`` when the budget runs out."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        result = read()
        if ready(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget:.0f}s; last read {result!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricData without ScanBy orders each series newest first, as TimestampDescending does,
    and when MaxDatapoints cuts the answer short the first page holds the newest datapoints.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricData.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2RealScanOrder")
    metric = "Depth"
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    first = minute - timedelta(minutes=12)
    stamps = [first + timedelta(minutes=i) for i in range(len(_VALUES))]
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": metric, "Timestamp": ts, "Value": v, "Unit": "Count"}
            for ts, v in zip(stamps, _VALUES)
        ],
    )
    query = [{
        "Id": "depth",
        "MetricStat": {"Metric": {"Namespace": namespace, "MetricName": metric},
                       "Period": 60, "Stat": "Sum"},
    }]
    window = {"StartTime": first, "EndTime": stamps[-1] + timedelta(minutes=1)}

    def series(**extra):
        page = cw.get_metric_data(MetricDataQueries=query, **window, **extra)
        res = page["MetricDataResults"][0]
        return list(zip(res["Timestamps"], res["Values"])), res["StatusCode"], page.get("NextToken")

    full = len(_VALUES)
    ascending = _wait_for(lambda: series(ScanBy="TimestampAscending"),
                          lambda r: len(r[0]) == full, ctx, "the ascending read of every datapoint")
    expected_newest_first = sorted(zip(stamps, _VALUES), reverse=True)
    assert ascending[0] == sorted(expected_newest_first), (
        f"TimestampAscending returned {ascending[0]!r}; expected the published points oldest first"
    )

    default = _wait_for(lambda: series(), lambda r: len(r[0]) == full, ctx,
                        "the read without ScanBy of every datapoint")
    assert default[0] == expected_newest_first, (
        f"GetMetricData without ScanBy returned {default[0]!r}; expected newest first "
        f"{expected_newest_first!r}"
    )
    assert default[1] == "Complete" and default[2] is None, (
        f"an unpaged read ended with status {default[1]!r} and token {default[2]!r}"
    )
    explicit = series(ScanBy="TimestampDescending")
    assert explicit[0] == default[0], (
        f"TimestampDescending returned {explicit[0]!r}, unlike the omitted-ScanBy order {default[0]!r}"
    )

    head = series(MaxDatapoints=_PAGE)
    assert head[0] == expected_newest_first[:_PAGE], (
        f"the first {_PAGE}-point page without ScanBy held {head[0]!r}; expected the newest "
        f"{expected_newest_first[:_PAGE]!r}"
    )
    assert head[1] == "PartialData" and head[2], (
        f"a page cut at {_PAGE} of {full} points ended with status {head[1]!r} and token {head[2]!r}"
    )
    tail = series(MaxDatapoints=_PAGE, NextToken=head[2])
    assert tail[0] == expected_newest_first[_PAGE:], (
        f"the page after the newest held {tail[0]!r}; expected the older {expected_newest_first[_PAGE:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
