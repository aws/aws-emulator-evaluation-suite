"""get-metric-data-dynamic-label-prop-names-each-series-by-its-own-dimensions."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-dynamic-label-prop-names-each-series-by-its-own-dimensions"
GROUP = "metric-aggregation"
SERVICES = ["cloudwatch"]

# Six minutes of a pipeline's internal time, its end-to-end lag, and the downstream dependency's latency.
_INTERNAL = [1605.6, 1720.6, 1550.6, 1810.6, 1660.6, 1590.6]
_QUARTZ = [18250.0, 19900.0, 18700.0, 19420.0, 18010.0, 19780.0]
_STAGE_LABEL = "${PROP('Dim.Operation')} on ${PROP('Dim.Camera_name')}"
_DEP_LABEL = ("${PROP('Dim.Service')}.${PROP('Dim.Operation')} ${PROP('MetricName')} "
              "${PROP('Stat')}/${PROP('Period')} in ${PROP('Namespace')}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetMetricData resolves ${PROP(...)} dynamic labels per query from that query's own metric.

    One label template over two series differing only in a dimension renders two different labels.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/graph-dynamic-labels.html
    """
    cw = ctx.client("cloudwatch")
    flint = ctx.unique_name("sim2real-flint-") + "/Flint"
    deps = flint + "/Dependencies"
    dep_dims = [{"Name": "Service", "Value": "Quartz"}, {"Name": "Operation", "Value": "ReportPerson"}]
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=12)
    stamps = [start + timedelta(minutes=i) for i in range(len(_QUARTZ))]
    cw.put_metric_data(Namespace=flint, MetricData=[
        m for ts, i, q in zip(stamps, _INTERNAL, _QUARTZ) for m in (
            {"MetricName": "Time", "Dimensions": _dims("InternalPipelineTime"), "Value": i,
             "Unit": "Milliseconds", "Timestamp": ts},
            {"MetricName": "Time", "Dimensions": _dims("FrameQuartzLag"), "Value": i + q,
             "Unit": "Milliseconds", "Timestamp": ts},
        )
    ])
    cw.put_metric_data(Namespace=deps, MetricData=[
        {"MetricName": "APILatency", "Dimensions": dep_dims, "Value": q, "Unit": "Milliseconds",
         "Timestamp": ts} for ts, q in zip(stamps, _QUARTZ)
    ])

    def stat(qid, ns, name, dims, label):
        return {"Id": qid, "Label": label, "ReturnData": True, "MetricStat": {
            "Metric": {"Namespace": ns, "MetricName": name, "Dimensions": dims},
            "Period": 60, "Stat": "Average"}}

    queries = [
        stat("fql", flint, "Time", _dims("FrameQuartzLag"), _STAGE_LABEL),
        stat("internal", flint, "Time", _dims("InternalPipelineTime"), _STAGE_LABEL),
        stat("quartz", deps, "APILatency", dep_dims, _DEP_LABEL),
    ]

    def fetch():
        resp = cw.get_metric_data(MetricDataQueries=queries, StartTime=start,
                                  EndTime=start + timedelta(minutes=len(_QUARTZ)),
                                  ScanBy="TimestampAscending")
        return {r["Id"]: r for r in resp["MetricDataResults"]}

    res = _poll(fetch, lambda r: all(len(r[k]["Values"]) == len(_QUARTZ) if k in r else False
                                     for k in ("fql", "internal", "quartz")),
                description="all six minutes of the three series readable through GetMetricData")
    assert res["internal"]["Values"] == _INTERNAL, (
        f"the labelled internal series must still carry its data: {res['internal']['Values']!r}"
    )
    want = {
        "fql": "FrameQuartzLag on ALL",
        "internal": "InternalPipelineTime on ALL",
        "quartz": f"Quartz.ReportPerson APILatency Average/60 in {deps}",
    }
    for qid, label in want.items():
        assert res[qid]["Label"] == label, (
            f"query {qid!r}: the label template should render as {label!r} from that query's own "
            f"dimensions, name, stat, period and namespace; got {res[qid]['Label']!r}"
        )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _dims(operation: str) -> list[dict]:
    """The two-dimension identity the pipeline publishes every Time datum under."""
    return [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": operation}]


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
