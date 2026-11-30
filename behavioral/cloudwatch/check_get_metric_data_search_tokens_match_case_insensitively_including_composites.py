"""get-metric-data-search-tokens-match-case-insensitively-including-composites."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-search-tokens-match-case-insensitively-including-composites"
GROUP = "metric-search"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SEARCH term matches a metric's generated tokens case-insensitively, composite terms included;
    a term whose own tokenization splits a word apart (couNT -> cou, NT) finds no token to match.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/search-expression-syntax.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-srchcase-")
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=4)
    cw.put_metric_data(Namespace=ns, MetricData=[{"MetricName": "CustomCount1", "Value": 1.0, "Timestamp": start}])
    window = (start - timedelta(minutes=2), start + timedelta(minutes=2))
    terms = ("count", "COUNT", "CustomCount", "Count1", "couNT", "customcount", "count1")

    def all_hits():
        sample = {term: _found(cw, ns, [], term, *window) for term in terms}
        samples.append(sample)
        return sample

    samples: list = []
    _poll(all_hits,
          lambda v: (len(samples) >= 3 and samples[-1] == samples[-2] == samples[-3]
                     and samples[-1]["count"] == [1.0]),
          description="the search index settling, after the plain case-insensitive term matches")
    hits = samples[-1]
    want = {"count": [1.0], "COUNT": [1.0], "CustomCount": [1.0], "Count1": [1.0],
            "couNT": [], "customcount": [1.0], "count1": [1.0]}
    assert hits == want, f"expected matches {want!r}, got {hits!r}"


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
