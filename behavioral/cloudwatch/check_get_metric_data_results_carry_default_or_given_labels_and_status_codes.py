"""get-metric-data-results-carry-default-or-given-labels-and-status-codes."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-data-results-carry-default-or-given-labels-and-status-codes"
GROUP = "metric-data"
SERVICES = ["cloudwatch"]


def _cap(ctx, wanted_s):
    """A poll deadline: wanted_s, kept inside the runner's remaining time."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _stat(namespace, metric, qid, label=None):
    query = {"Id": qid, "MetricStat": {"Metric": {"Namespace": namespace, "MetricName": metric},
                                        "Period": 60, "Stat": "Sum"}}
    if label is not None:
        query["Label"] = label
    return query


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Each GetMetricData result carries a label (the metric name or the expression Id unless one
    is given) and a status code: Complete when the window is whole, PartialData when a page stops
    short, with the label unchanged on every page.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cw-labels/")
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=8)
    start, end = minute, minute + timedelta(minutes=4)
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": name, "Timestamp": minute + timedelta(minutes=i), "Value": base + i}
        for name, base in (("Apples", 10.0), ("Pears", 20.0)) for i in range(4)
    ])
    apples = [10.0, 11.0, 12.0, 13.0]
    pears = [20.0, 21.0, 22.0, 23.0]
    stamps = [minute + timedelta(minutes=i) for i in range(4)]

    queries = [
        _stat(namespace, "Apples", "fruit_a"),
        _stat(namespace, "Pears", "fruit_p", label="pear tally"),
        {"Id": "both", "Expression": "fruit_a + fruit_p"},
        {"Id": "gap", "Expression": "fruit_p - fruit_a", "Label": "pear lead"},
    ]

    deadline = time.monotonic() + _cap(ctx, 180.0)
    by_id = {}
    while True:
        resp = cw.get_metric_data(MetricDataQueries=queries, StartTime=start, EndTime=end,
                                  ScanBy="TimestampAscending")
        by_id = {r["Id"]: r for r in resp["MetricDataResults"]}
        if len(by_id.get("fruit_a", {}).get("Values", [])) == 4 and len(by_id["fruit_p"]["Values"]) == 4:
            break
        assert time.monotonic() < deadline, f"the published minutes never became readable; last read {by_id!r}"
        time.sleep(2.0)

    assert "NextToken" not in resp, f"a whole window should not paginate, got token in {sorted(resp)!r}"
    want = {
        "fruit_a": ("Apples", apples),
        "fruit_p": ("pear tally", pears),
        "both": ("both", [a + p for a, p in zip(apples, pears)]),
        "gap": ("pear lead", [p - a for a, p in zip(apples, pears)]),
    }
    got = {qid: (r["Label"], r["Values"]) for qid, r in by_id.items()}
    assert got == want, f"expected labels and values {want!r}, got {got!r}"
    for qid, r in by_id.items():
        assert r["StatusCode"] == "Complete", f"{qid}: whole-window status was {r['StatusCode']!r}"
        assert [t.astimezone(timezone.utc) for t in r["Timestamps"]] == stamps, (
            f"{qid}: timestamps {r['Timestamps']!r} differ from the published minutes"
        )

    # A two-slot page budget over two four-minute series stops each short of its window.
    paged = queries[:2]
    pages, token = [], None
    while len(pages) < 8:
        kwargs = {"NextToken": token} if token else {}
        page = cw.get_metric_data(MetricDataQueries=paged, StartTime=start, EndTime=end,
                                  ScanBy="TimestampAscending", MaxDatapoints=2, **kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            break
    assert not token, f"pagination did not finish within {len(pages)} pages"
    first = {r["Id"]: r["StatusCode"] for r in pages[0]["MetricDataResults"]}
    assert "PartialData" in first.values(), f"the first two-slot page should be PartialData, got {first!r}"
    last = {r["Id"]: r["StatusCode"] for r in pages[-1]["MetricDataResults"]}
    assert set(last.values()) == {"Complete"}, f"the last page should be Complete, got {last!r}"

    labels = {(r["Id"], r["Label"]) for p in pages for r in p["MetricDataResults"]}
    assert labels == {("fruit_a", "Apples"), ("fruit_p", "pear tally")}, (
        f"labels changed across pages: {sorted(labels)!r}"
    )
    joined = {"fruit_a": [], "fruit_p": []}
    for p in pages:
        for r in p["MetricDataResults"]:
            joined[r["Id"]].extend(r["Values"])
    assert joined == {"fruit_a": apples, "fruit_p": pears}, (
        f"pages did not reassemble each series once in order, got {joined!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
