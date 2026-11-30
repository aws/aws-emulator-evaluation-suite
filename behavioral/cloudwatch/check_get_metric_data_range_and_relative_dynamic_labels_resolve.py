"""get-metric-data-range-and-relative-dynamic-labels-resolve."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-range-and-relative-dynamic-labels-resolve"
GROUP = "metric-aggregation"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """Range and relative-time dynamic labels render from the returned datapoints, not as literal text.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/graph-dynamic-labels.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-dynrng-") + "/Queue"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=7)
    values = [3.0, 9.0, 1.0, 4.0]
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Depth", "Value": v, "Unit": "Count", "Timestamp": start + timedelta(minutes=i)}
        for i, v in enumerate(values)
    ])
    labels = {"rng": "spread ${MIN_MAX_RANGE}", "drift": "drift ${FIRST_LAST_RANGE}",
              "age": "age ${LAST_TIME_RELATIVE}", "span": "span ${FIRST_LAST_TIME_RANGE}"}
    queries = [_stat(qid, ns, "Depth", return_data=True, label=lbl) for qid, lbl in labels.items()]

    def fetch():
        res = cw.get_metric_data(MetricDataQueries=queries, StartTime=start - timedelta(minutes=2),
                                 EndTime=start + timedelta(minutes=5))["MetricDataResults"]
        return {r["Id"]: r for r in res}

    res = _poll(fetch, lambda r: all(len(r[q]["Values"]) == len(values) for q in labels if q in r),
                description="the four Depth datapoints readable")
    for qid, want in (("rng", 8.0), ("drift", 1.0)):
        label = res[qid]["Label"]
        assert "${" not in label, f"the {labels[qid]!r} label came back verbatim: {label!r}"
        assert _number(label.split(" ", 1)[1]) == want, (
            f"{labels[qid]!r} over {values!r} must render {want}, got label {label!r}"
        )
    for qid in ("age", "span"):
        assert "${" not in res[qid]["Label"], (
            f"the {labels[qid]!r} label must be resolved, got it back verbatim: {res[qid]['Label']!r}"
        )


def _number(text):
    """The rendered number, or None when the label part is not numeric."""
    try:
        return float(text)
    except ValueError:
        return None


def _stat(qid, ns, name, stat="Sum", dims=None, return_data=False, label=None):
    """A MetricStat query over one minute-resolution series."""
    q = {"Id": qid, "ReturnData": return_data, "MetricStat": {
        "Metric": {"Namespace": ns, "MetricName": name, "Dimensions": dims or []},
        "Period": 60, "Stat": stat}}
    if label is not None:
        q["Label"] = label
    return q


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
