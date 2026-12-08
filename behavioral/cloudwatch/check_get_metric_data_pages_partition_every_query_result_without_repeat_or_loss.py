"""get-metric-data-pages-partition-every-query-result-without-repeat-or-loss."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-pages-partition-every-query-result-without-repeat-or-loss"
GROUP = "pagination"
SERVICES = ["cloudwatch"]

_PAGE_SIZE = 3
_MAX_PAGES = 20


def _series(response):
    """Map each result Id to its (timestamp, value) pairs and status code."""
    return {
        r["Id"]: (list(zip(r["Timestamps"], r["Values"])), r["StatusCode"])
        for r in response["MetricDataResults"]
    }


def _wait_for(read, done, budget_s):
    """Return ``read()`` once ``done`` holds on it; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"datapoints not readable within {budget_s}s; last answer {answer!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following GetMetricData's NextToken page by page yields, per query, exactly the full
    result in ascending time order: no datapoint repeated or dropped, and only the last page
    carries no token, with each query ending Complete.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name()
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    # Two series of different lengths so pages must cross from one query into the next.
    written = {
        "latency": {minute - timedelta(minutes=k): float(10 * k + 3) for k in range(1, 8)},
        "errors": {minute - timedelta(minutes=k): float(500 + k) for k in range(2, 6)},
    }
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": metric, "Timestamp": ts, "Value": value, "Unit": "Count"}
            for metric, points in written.items()
            for ts, value in points.items()
        ],
    )

    queries = [
        {
            "Id": metric,
            "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": metric},
                "Period": 60,
                "Stat": "Sum",
            },
        }
        for metric in written
    ]
    window = {"StartTime": minute - timedelta(minutes=10), "EndTime": minute + timedelta(minutes=1)}
    expected = {metric: sorted(points.items()) for metric, points in written.items()}

    full = _wait_for(
        lambda: cw.get_metric_data(MetricDataQueries=queries, **window),
        lambda r: {k: sorted(v[0]) for k, v in _series(r).items()} == expected,
        budget_s=180,
    )
    assert "NextToken" not in full, f"an unbounded read still returned a NextToken: {full.get('NextToken')!r}"
    full_status = {k: v[1] for k, v in _series(full).items()}
    assert full_status == {"latency": "Complete", "errors": "Complete"}, (
        f"an unbounded read reported statuses {full_status!r}, expected Complete for both"
    )

    collected = {metric: [] for metric in written}
    last_status = {}
    pages = []
    token = None
    for _ in range(_MAX_PAGES):
        extra = {"NextToken": token} if token else {}
        page = cw.get_metric_data(
            MetricDataQueries=queries, MaxDatapoints=_PAGE_SIZE, ScanBy="TimestampAscending",
            **window, **extra,
        )
        series = _series(page)
        pages.append({k: (len(v[0]), v[1]) for k, v in series.items()})
        total = sum(len(v[0]) for v in series.values())
        assert total <= _PAGE_SIZE, (
            f"page {len(pages)} held {total} datapoints, above MaxDatapoints={_PAGE_SIZE}: {series!r}"
        )
        for qid, (pairs, status) in series.items():
            assert qid in collected, f"page {len(pages)} returned an unknown result Id {qid!r}"
            assert last_status.get(qid) != "Complete", (
                f"query {qid!r} reappeared on page {len(pages)} after it reported Complete; pages {pages!r}"
            )
            collected[qid].extend(pairs)
            last_status[qid] = status
        token = page.get("NextToken")
        if not token:
            break
        assert isinstance(token, str) and token.strip() == token and token, (
            f"page {len(pages)} returned a malformed NextToken of type {type(token).__name__}"
        )
    else:
        raise AssertionError(f"still paging after {_MAX_PAGES} pages of {_PAGE_SIZE}; pages {pages!r}")

    assert collected == expected, (
        f"the pages concatenated to {collected!r}, expected each query's datapoints oldest first {expected!r}"
    )
    assert last_status == {"latency": "Complete", "errors": "Complete"}, (
        f"the final status per query was {last_status!r}, expected Complete for both; pages {pages!r}"
    )
    for number, page in enumerate(pages[:-1], start=1):
        for qid, (_count, status) in page.items():
            if any(qid in later for later in pages[number:]):
                assert status == "PartialData", (
                    f"query {qid!r} reported {status!r} on page {number} although later pages continue it; "
                    f"pages {pages!r}"
                )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
