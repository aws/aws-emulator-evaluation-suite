"""get-metric-data-search-dynamic-label-resolves-per-series."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-search-dynamic-label-resolves-per-series"
GROUP = "metric-aggregation"
SERVICES = ["cloudwatch"]

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency
_HOSTS = ("web-1", "web-2", "web-3")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ${PROP('Dim.Host')} label on a SEARCH expression renders each found series' own Host value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/graph-dynamic-labels.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-dynlbl-") + "/Fleet"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=5)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Latency", "Dimensions": [{"Name": "Host", "Value": h}], "Value": float(i + 1),
         "Unit": "Milliseconds", "Timestamp": start} for i, h in enumerate(_HOSTS)
    ])
    query = {"Id": "s", "Label": "latency on ${PROP('Dim.Host')}",
             "Expression": f"SEARCH('{{{ns},Host}} MetricName=\"Latency\"', 'Sum', 60)"}

    def fetch():
        res = cw.get_metric_data(MetricDataQueries=[query], StartTime=start - timedelta(minutes=2),
                                 EndTime=start + timedelta(minutes=2))["MetricDataResults"]
        return [r for r in res if r["Values"]]

    found = _poll(fetch, lambda r: len(r) == len(_HOSTS),
                  description="all three hosts found by the search expression")
    by_value = {r["Values"][0]: r["Label"] for r in found}
    want = {float(i + 1): f"latency on {h}" for i, h in enumerate(_HOSTS)}
    assert by_value == want, (
        f"each searched series must carry its own Host in the label, expected {want!r}, got {by_value!r}"
    )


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
