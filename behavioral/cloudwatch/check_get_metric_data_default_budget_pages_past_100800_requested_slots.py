"""get-metric-data-default-budget-pages-past-100800-requested-slots."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-default-budget-pages-past-100800-requested-slots"
GROUP = "metric-data"
SERVICES = ["cloudwatch"]

# Three hours at Period=1 is 10,800 slots per query: nine queries ask for 97,200 slots, ten for 108,000.
_WINDOW = timedelta(hours=3)


def _cap(ctx, wanted_s):
    """A poll deadline: wanted_s, kept inside the runner's remaining time."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _query(namespace, i):
    return {"Id": f"s{i}", "MetricStat": {"Metric": {"Namespace": namespace, "MetricName": f"Slot{i}"},
                                          "Period": 1, "Stat": "Sum"}}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """Without MaxDatapoints a GetMetricData page holds at most 100,800 requested slots: 97,200
    return Complete in one page, 108,000 return PartialData with a NextToken whose pages deliver
    every published point once.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cw-budget/")
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = end - _WINDOW
    # One high-resolution point per metric, each at its own second inside the window's last minute.
    stamp = {i: end - timedelta(seconds=50 - 3 * i) for i in range(10)}
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": f"Slot{i}", "Timestamp": stamp[i], "Value": float(i + 1), "StorageResolution": 1}
        for i in range(10)
    ])
    want = {f"s{i}": [(stamp[i], float(i + 1))] for i in range(10)}

    def collect(n, **extra):
        found, pages, token = {f"s{i}": [] for i in range(n)}, [], None
        while len(pages) < 10:
            kwargs = dict(extra, NextToken=token) if token else dict(extra)
            page = cw.get_metric_data(MetricDataQueries=[_query(namespace, i) for i in range(n)],
                                      StartTime=start, EndTime=end, **kwargs)
            pages.append(page)
            for r in page["MetricDataResults"]:
                found[r["Id"]].extend((t.astimezone(timezone.utc), v) for t, v in zip(r["Timestamps"], r["Values"]))
            token = page.get("NextToken")
            if not token:
                return found, pages
        raise AssertionError(f"{n} queries still paginating after {len(pages)} pages")

    # Poll the over-budget read until every point is readable, so the in-budget read sees them too.
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        ten, ten_pages = collect(10)
        if ten == want:
            break
        assert time.monotonic() < deadline, f"the ten published points never became readable; last {ten!r}"
        time.sleep(2.0)
    first = {r["Id"]: r["StatusCode"] for r in ten_pages[0]["MetricDataResults"]}
    assert "NextToken" in ten_pages[0], "108,000 slots should exceed the default budget and return a NextToken"
    assert "PartialData" in first.values(), f"the first over-budget page should report PartialData, got {first!r}"
    last = {r["Id"]: r["StatusCode"] for r in ten_pages[-1]["MetricDataResults"]}
    assert set(last.values()) == {"Complete"}, f"the final page should be Complete, got {last!r}"

    nine, nine_pages = collect(9)
    assert "NextToken" not in nine_pages[0], "97,200 slots should fit the default budget without a NextToken"
    statuses = {r["Id"]: r["StatusCode"] for r in nine_pages[0]["MetricDataResults"]}
    assert set(statuses.values()) == {"Complete"}, f"nine queries in budget should be Complete, got {statuses!r}"
    nine_want = {k: v for k, v in want.items() if int(k[1:]) < 9}
    assert nine == nine_want, f"the in-budget page should hold each of the nine points, got {nine!r}"

    # Naming the default explicitly behaves as omitting it: the same split, the same reassembly.
    named, named_pages = collect(10, MaxDatapoints=100800)
    assert "NextToken" in named_pages[0], "MaxDatapoints=100800 over 108,000 slots should return a NextToken"
    named_first = {r["Id"]: r["StatusCode"] for r in named_pages[0]["MetricDataResults"]}
    assert "PartialData" in named_first.values(), (
        f"the first page under MaxDatapoints=100800 should report PartialData, got {named_first!r}")
    named_last = {r["Id"]: r["StatusCode"] for r in named_pages[-1]["MetricDataResults"]}
    assert set(named_last.values()) == {"Complete"}, (
        f"the final page under MaxDatapoints=100800 should be Complete, got {named_last!r}")
    assert named == want, f"pages under MaxDatapoints=100800 should hold each point once, got {named!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
