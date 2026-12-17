"""search-quoted-dimension-key-matches-unquoted-key."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "search-quoted-dimension-key-matches-unquoted-key"
GROUP = "metric-search"
SERVICES = ["cloudwatch"]

_METRIC = "Requests"
_TARGET = ({"Environment": "local", "Service": "api"}, 42.0)
# "local" sits under Service here, so a search that ignores which key a quoted name designates
# would wrongly match it; the other differs only in its Environment value.
_DECOYS = (
    ({"Environment": "prod", "Service": "local"}, 7.0),
    ({"Environment": "staging", "Service": "api"}, 13.0),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SEARCH designator whose dimension key is double-quoted selects the same single series as
    the unquoted key, with and without a quoted metric schema, and leaves out every decoy series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/search-expression-syntax.html"""
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("QuotedKey")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=1)

    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {
                "MetricName": _METRIC,
                "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()],
                "Timestamp": stamp,
                "Value": value,
                "Unit": "Count",
            }
            for dims, value in (_TARGET, *_DECOYS)
        ],
    )

    terms = {
        "unquoted": f'Namespace="{namespace}" MetricName="{_METRIC}" Environment="local"',
        "quoted": f'Namespace="{namespace}" MetricName="{_METRIC}" "Environment"="local"',
        "schema": (
            f'{{"{namespace}","Environment","Service"}} '
            f'MetricName="{_METRIC}" "Environment"="local"'
        ),
    }
    queries = [
        {"Id": qid, "Expression": f"SEARCH('{term}', 'Sum', 60)", "Period": 60, "ReturnData": True}
        for qid, term in terms.items()
    ]

    def _read() -> dict[str, list[dict]]:
        by_id: dict[str, list[dict]] = {qid: [] for qid in terms}
        token = None
        while True:
            kwargs = {"NextToken": token} if token else {}
            page = cw.get_metric_data(
                MetricDataQueries=queries,
                StartTime=stamp - timedelta(minutes=5),
                EndTime=stamp + timedelta(minutes=5),
                ScanBy="TimestampAscending",
                **kwargs,
            )
            for result in page["MetricDataResults"]:
                by_id.setdefault(result["Id"], []).append(result)
            token = page.get("NextToken")
            if not token:
                return by_id

    # SEARCH resolves against the metric index, which is filled after the datapoint is stored.
    results = _poll_until(
        ctx,
        _read,
        lambda r: all(any(s["Values"] for s in r[qid]) for qid in terms),
        "every SEARCH form returning a series with datapoints",
    )

    assert set(results) == set(terms), (
        f"GetMetricData answered query ids {sorted(results)!r}, expected {sorted(terms)!r}"
    )
    labels = {}
    for qid, series in results.items():
        assert len(series) == 1, (
            f"query {qid!r} ({terms[qid]!r}) returned {len(series)} series, expected exactly the "
            f"one with Environment=local; labels {[s.get('Label') for s in series]!r}, "
            f"values {[s.get('Values') for s in series]!r}"
        )
        only = series[0]
        assert only["StatusCode"] == "Complete", (
            f"query {qid!r} came back with StatusCode {only['StatusCode']!r}, expected 'Complete'"
        )
        assert [float(v) for v in only["Values"]] == [_TARGET[1]], (
            f"query {qid!r} returned values {only['Values']!r}, expected [{_TARGET[1]!r}], the "
            f"Environment=local datapoint; decoys carry {[v for _, v in _DECOYS]!r}"
        )
        got = [t.astimezone(timezone.utc) for t in only["Timestamps"]]
        assert got == [stamp], (
            f"query {qid!r} returned timestamps {got!r}, expected the published minute [{stamp!r}]"
        )
        labels[qid] = only["Label"]
    assert len(set(labels.values())) == 1, (
        f"the three SEARCH forms labelled their series differently: {labels!r}; a quoted key must "
        f"select the same series as the unquoted one"
    )


def _poll_until(ctx, read, done, what: str):
    """Read until done(result) holds, backing off from 1 s; fail once the check's budget nears."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (left if left is not None else 300.0) - 30.0)
    delay = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
