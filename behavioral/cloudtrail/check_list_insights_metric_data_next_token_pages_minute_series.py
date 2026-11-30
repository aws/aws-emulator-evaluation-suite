"""list-insights-metric-data-next-token-pages-minute-series."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "list-insights-metric-data-next-token-pages-minute-series"
GROUP = "insights"
SERVICES = ["cloudtrail"]

_PERIOD_S = 60
_POINTS = 10
_PAGE = 3
_MAX_PAGES = 10


def _series_query(start: datetime) -> dict:
    """A minute-aligned window of _POINTS one-minute periods, every period filled."""
    return {
        "EventSource": "cloudtrail.amazonaws.com",
        "EventName": "DescribeTrails",
        "InsightType": "ApiCallRateInsight",
        "StartTime": start,
        "EndTime": start + timedelta(seconds=_PERIOD_S * _POINTS),
        "Period": _PERIOD_S,
        "DataType": "FillWithZeros",
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """With FillWithZeros, a ten-minute window returns one datapoint per minute from StartTime.
    Paged with MaxResults 3, it follows NextToken to a last page with none, and the pages join to
    the series one unpaged call returns.
    """
    ct = ctx.client("cloudtrail")
    # Ten minutes that ended five minutes ago: a window no new datapoint can enter.
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=15)
    query = _series_query(start)
    minutes = [start + timedelta(seconds=_PERIOD_S * k) for k in range(_POINTS)]

    whole = ct.list_insights_metric_data(**query)
    assert "NextToken" not in whole, (
        f"an unpaged read of {_POINTS} datapoints returned a NextToken: {whole.get('NextToken')!r}"
    )
    assert whole["Timestamps"] == minutes, (
        f"the unpaged series has timestamps {whole['Timestamps']!r}, expected the {_POINTS} "
        f"minutes from {start.isoformat()}: {minutes!r}"
    )
    assert len(whole["Values"]) == _POINTS, (
        f"the unpaged series holds {len(whole['Values'])} values, expected {_POINTS}"
    )

    stamps: list = []
    values: list = []
    sizes: list[int] = []
    token = None
    for _ in range(_MAX_PAGES):
        kwargs = dict(query, MaxResults=_PAGE)
        if token is not None:
            kwargs["NextToken"] = token
        page = ct.list_insights_metric_data(**kwargs)
        assert len(page["Timestamps"]) == len(page["Values"]), (
            f"a page paired {len(page['Timestamps'])} timestamps with {len(page['Values'])} values"
        )
        assert page["EventName"] == "DescribeTrails", f"a page echoed {page.get('EventName')!r}"
        sizes.append(len(page["Timestamps"]))
        stamps.extend(page["Timestamps"])
        values.extend(page["Values"])
        token = page.get("NextToken")
        if token is None:
            break
    assert token is None, f"NextToken was still returned after {_MAX_PAGES} pages; sizes {sizes!r}"

    assert sizes == [3, 3, 3, 1], (
        f"MaxResults {_PAGE} over {_POINTS} datapoints paged as {sizes!r}, expected [3, 3, 3, 1]"
    )
    assert stamps == minutes, (
        f"the paged timestamps {stamps!r} differ from the {_POINTS} minutes from "
        f"{start.isoformat()}"
    )
    assert values == whole["Values"], (
        f"the paged values {values!r} differ from the unpaged series {whole['Values']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
