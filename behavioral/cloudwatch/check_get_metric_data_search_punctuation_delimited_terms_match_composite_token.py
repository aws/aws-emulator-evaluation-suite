"""get-metric-data-search-punctuation-delimited-terms-match-composite-token."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-search-punctuation-delimited-terms-match-composite-token"
GROUP = "metric-search"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A search term joined by any non-alphanumeric delimiter matches the same composite metric-name token.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/search-expression-syntax.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-srchtok-")
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[
        {"MetricName": "Network-Errors_2", "Value": 5.0, "Timestamp": start},
        {"MetricName": "DiskReads", "Value": 9.0, "Timestamp": start},
    ])
    window = (start - timedelta(minutes=2), start + timedelta(minutes=2))
    _poll(lambda: _found(cw, ns, [], "network-errors", *window), lambda v: v == [5.0],
          description="the Network-Errors_2 series found by a hyphenated term")
    got = {}
    for term in ("network/errors", "network+errors", "Network_Errors"):
        got[term] = _poll(lambda t=term: _found(cw, ns, [], t, *window), lambda v: v == [5.0],
                          description=f"Network-Errors_2 found by the delimiter form {term!r}")
    assert got == {term: [5.0] for term in got}, (
        f"every delimiter form must find only Network-Errors_2, got {got!r}"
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
