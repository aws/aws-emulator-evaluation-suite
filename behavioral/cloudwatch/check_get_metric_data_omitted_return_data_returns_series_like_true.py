"""get-metric-data-omitted-return-data-returns-series-like-true."""
from __future__ import annotations

import random
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-omitted-return-data-returns-series-like-true"
GROUP = "metric-data-queries"
SERVICES = ["cloudwatch"]

_MINUTES = 3


def _wait_for(ctx, read, ready, what: str, cap_s: float = 150.0):
    """Read until ``ready(answer)``; raise naming ``what`` and the last answer when time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    answer = read()
    while not ready(answer):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {cap:.0f}s; last answer {answer!r}")
        time.sleep(2.0)
        answer = read()
    return answer


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A MetricStat query sent without ReturnData returns its timestamps and values exactly as the
    same query with ReturnData true does, while ReturnData false hides it from the results.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_MetricDataQuery.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cwrd-ns-")
    metric = "QueueDepth"
    first = (datetime.now(timezone.utc) - timedelta(minutes=6)).replace(second=0, microsecond=0)
    minutes = [first + timedelta(minutes=i) for i in range(_MINUTES)]
    values = [float(v) for v in random.SystemRandom().sample(range(10, 9000), _MINUTES)]
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": metric, "Timestamp": ts, "Value": v, "Unit": "Count"}
            for ts, v in zip(minutes, values)
        ],
    )

    stat = {"Metric": {"Namespace": namespace, "MetricName": metric}, "Period": 60, "Stat": "Sum"}
    queries = [
        {"Id": "implicit", "MetricStat": stat},
        {"Id": "explicit", "MetricStat": stat, "ReturnData": True},
        {"Id": "silent", "MetricStat": stat, "ReturnData": False},
        {"Id": "doubled", "Expression": "silent * 2"},
    ]

    def read():
        answer = cw.get_metric_data(
            MetricDataQueries=queries,
            StartTime=first,
            EndTime=first + timedelta(minutes=_MINUTES),
            ScanBy="TimestampAscending",
        )
        return {r["Id"]: r for r in answer["MetricDataResults"]}

    results = _wait_for(
        ctx, read,
        lambda rs: bool(rs) and all(len(r.get("Values", [])) == _MINUTES for r in rs.values()),
        "every returned query carrying all three published minutes",
    )

    assert set(results) == {"implicit", "explicit", "doubled"}, (
        f"returned query ids were {sorted(results)!r}; expected implicit, explicit and doubled"
    )
    implicit, explicit, doubled = results["implicit"], results["explicit"], results["doubled"]
    for r in (implicit, explicit, doubled):
        assert r["StatusCode"] == "Complete", f"query {r['Id']} reported {r['StatusCode']!r}: {r!r}"
    stamps = [t.astimezone(timezone.utc) for t in implicit["Timestamps"]]
    assert stamps == minutes, (
        f"the query without ReturnData returned timestamps {stamps!r}, expected {minutes!r}"
    )
    assert implicit["Values"] == values, (
        f"the query without ReturnData returned values {implicit['Values']!r}, expected {values!r}"
    )
    assert implicit["Timestamps"] == explicit["Timestamps"], (
        f"timestamps differ: omitted {implicit['Timestamps']!r}, true {explicit['Timestamps']!r}"
    )
    assert implicit["Values"] == explicit["Values"], (
        f"values differ: omitted {implicit['Values']!r}, true {explicit['Values']!r}"
    )
    assert doubled["Values"] == [v * 2 for v in values], (
        f"the expression over the hidden query returned {doubled['Values']!r}, "
        f"expected {[v * 2 for v in values]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
