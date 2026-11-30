"""get-metric-data-search-parenthesised-boolean-groups."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-search-parenthesised-boolean-groups"
GROUP = "metric-search"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """SEARCH honours parenthesised OR/AND groups, including a nested group, when selecting series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/search-expression-syntax.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-srchgrp-")
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": name, "Dimensions": [{"Name": "FunctionName", "Value": fn}], "Value": v, "Timestamp": start}
        for name, fn, v in (("Errors", "ProjectB-api", 2.0), ("Invocations", "ProjectA-api", 3.0),
                            ("Invocations", "Other-api", 4.0))
    ])
    window = (start - timedelta(minutes=2), start + timedelta(minutes=2))
    _poll(lambda: _found(cw, ns, ["FunctionName"], "api", *window), lambda v: v == [2.0, 3.0, 4.0],
          description="all three series found by a plain search term")
    both = _poll(lambda: _found(cw, ns, ["FunctionName"], "(Errors OR Invocations)", *window),
                lambda v: v == [2.0, 3.0, 4.0],
                description="(Errors OR Invocations) finding all three series")
    assert both == [2.0, 3.0, 4.0], f"(Errors OR Invocations) must find all three series, got {both!r}"
    nested = _poll(lambda: _found(cw, ns, ["FunctionName"],
                    'MetricName="Errors" OR (MetricName="Invocations" AND (ProjectA OR ProjectB))', *window),
                   lambda v: v == [2.0, 3.0],
                   description="the nested group finding Errors plus ProjectA's Invocations")
    assert nested == [2.0, 3.0], (
        f"the nested group must find Errors plus ProjectA's Invocations, never Other-api, got {nested!r}"
    )


def _found(cw, ns, schema_dims, term, start, end):
    """Sorted first values of the series a SEARCH over the namespace finds for a search term."""
    schema = ",".join([ns, *schema_dims])
    expr = f"SEARCH('{{{schema}}} {term}', 'Sum', 60)"
    res = cw.get_metric_data(MetricDataQueries=[{"Id": "s", "Expression": expr}],
                             StartTime=start, EndTime=end)["MetricDataResults"]
    return sorted(r["Values"][0] for r in res if r["Values"])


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
