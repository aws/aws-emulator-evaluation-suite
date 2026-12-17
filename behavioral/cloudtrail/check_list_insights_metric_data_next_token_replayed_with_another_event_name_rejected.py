"""list-insights-metric-data-next-token-replayed-with-another-event-name-rejected."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-next-token-replayed-with-another-event-name-rejected"
GROUP = "insights"
SERVICES = ["cloudtrail"]


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused call answers; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a cursor carried to another EventName was accepted: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ListInsightsMetricData NextToken is refused once the EventName changes, while the same
    cursor still continues its own query and the other EventName reads fine without one.
    """
    trail_api = ctx.client("cloudtrail")
    # A closed six-minute window ending ten minutes ago, read two zero-filled minutes per page.
    stop = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=10)
    begin = stop - timedelta(minutes=6)
    minute = [begin + timedelta(minutes=k) for k in range(6)]
    series = {
        "EventSource": "cloudtrail.amazonaws.com",
        "EventName": "DescribeTrails",
        "InsightType": "ApiCallRateInsight",
        "StartTime": begin,
        "EndTime": stop,
        "Period": 60,
        "DataType": "FillWithZeros",
        "MaxResults": 2,
    }
    other = dict(series, EventName="GetTrailStatus")

    opening = trail_api.list_insights_metric_data(**series)
    assert opening["Timestamps"] == minute[:2], (
        f"the opening page read {opening['Timestamps']!r}, expected {minute[:2]!r}"
    )
    cursor = opening.get("NextToken")
    assert cursor, f"six minutes read two at a time ended after one page: {opening!r}"

    got = _refused(lambda: trail_api.list_insights_metric_data(**other, NextToken=cursor))
    assert got == ("InvalidParameterException", "NextToken is not valid."), (
        f"the cursor replayed for GetTrailStatus was refused as {got!r}"
    )

    fresh = trail_api.list_insights_metric_data(**other)
    assert fresh["EventName"] == "GetTrailStatus", f"the fresh read echoed {fresh.get('EventName')!r}"
    assert fresh["Timestamps"] == minute[:2], (
        f"GetTrailStatus read without a cursor gave {fresh['Timestamps']!r}, expected {minute[:2]!r}"
    )

    resumed = trail_api.list_insights_metric_data(**series, NextToken=cursor)
    assert resumed["EventName"] == "DescribeTrails", (
        f"the resumed page echoed {resumed.get('EventName')!r}"
    )
    assert resumed["Timestamps"] == minute[2:4], (
        f"the cursor resumed at {resumed['Timestamps']!r}, expected {minute[2:4]!r}"
    )
    assert len(resumed["Values"]) == 2, f"the resumed page held {len(resumed['Values'])} values"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
