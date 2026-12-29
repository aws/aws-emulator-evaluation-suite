"""leading-colon-namespace-read-by-get-metric-statistics-refused-by-get-metric-data."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "leading-colon-namespace-read-by-get-metric-statistics-refused-by-get-metric-data"
GROUP = "namespaces"
SERVICES = ["cloudwatch"]

_VALUE = 7.0


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _until(observe, budget_s: float, what: str):
    """The first truthy ``observe()`` result, read every 2 s for at most ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        result = observe()
        if result:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was not observed within {budget_s:.0f}s")
        time.sleep(2.0)


def _metric_stat_read(cw, namespace: str, metric: str, start: datetime, end: datetime) -> dict:
    query = {
        "Id": "q1",
        "MetricStat": {
            "Metric": {"Namespace": namespace, "MetricName": metric},
            "Period": 60,
            "Stat": "Sum",
        },
    }
    return cw.get_metric_data(MetricDataQueries=[query], StartTime=start, EndTime=end)


def _namespaces_holding(cw, metric: str) -> set[str]:
    """Every namespace ListMetrics reports for ``metric``, across all pages."""
    pages = cw.get_paginator("list_metrics").paginate(MetricName=metric)
    return {m["Namespace"] for page in pages for m in page["Metrics"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A datapoint published under a namespace that begins with a colon is stored, listed and read
    back by GetMetricStatistics, yet GetMetricData refuses that namespace by pattern; the
    inner-colon neighbour reads back through GetMetricData.
    """
    cw = ctx.client("cloudwatch")
    stem = ctx.unique_name("sim2real-behav-cwns-")
    inner = f"{stem}:inner"
    leading = f":{stem}"
    metric = ctx.unique_name("ColonProbe-")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    datum = {"MetricName": metric, "Timestamp": stamp, "Value": _VALUE, "Unit": "Count"}
    start, end = stamp - timedelta(minutes=5), stamp + timedelta(minutes=5)

    cw.put_metric_data(Namespace=inner, MetricData=[datum])
    cw.put_metric_data(Namespace=leading, MetricData=[datum])

    def inner_series():
        result = _metric_stat_read(cw, inner, metric, start, end)["MetricDataResults"][0]
        return result if result["Values"] else None

    series = _until(inner_series, _cap(ctx, 240.0), f"the datapoint under {inner!r}")
    assert series["Values"] == [_VALUE], (
        f"the datapoint under {inner!r} read back as {series['Values']!r}, expected [{_VALUE}]"
    )
    assert [t.astimezone(timezone.utc) for t in series["Timestamps"]] == [stamp], (
        f"the datapoint read back at {series['Timestamps']!r}, expected [{stamp!r}]"
    )

    want = {inner, leading}

    def both_listed():
        got = _namespaces_holding(cw, metric)
        return got if want <= got else None

    listed = _until(both_listed, _cap(ctx, 600.0), f"{metric!r} listed under both namespaces")
    assert listed == want, f"ListMetrics reported {sorted(listed)!r} for {metric!r}"

    def leading_points():
        return cw.get_metric_statistics(
            Namespace=leading, MetricName=metric, StartTime=start, EndTime=end,
            Period=60, Statistics=["Sum"],
        )["Datapoints"]

    points = _until(leading_points, _cap(ctx, 240.0), f"the datapoint under {leading!r}")
    got = [(p["Timestamp"].astimezone(timezone.utc), p["Sum"], p["Unit"]) for p in points]
    assert got == [(stamp, _VALUE, "Count")], (
        f"GetMetricStatistics on {leading!r} returned {got!r}, expected [({stamp!r}, {_VALUE}, "
        f"'Count')]"
    )

    code, message = _refusal(lambda: _metric_stat_read(cw, leading, metric, start, end))
    expected = (
        "1 validation error detected: Value at 'metricDataQueries.1.member.metricStat.metric."
        "namespace' failed to satisfy constraint: Member must satisfy regular expression "
        "pattern: [^:].*"
    )
    assert (code, message) == ("ValidationError", expected), (
        f"reading {leading!r} through GetMetricData was refused with {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
