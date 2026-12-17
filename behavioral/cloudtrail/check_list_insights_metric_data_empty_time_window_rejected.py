"""list-insights-metric-data-empty-time-window-rejected."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-empty-time-window-rejected"
GROUP = "insights"
SERVICES = ["cloudtrail"]


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused call answers; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a window whose StartTime equals its EndTime was served: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """EndTime is exclusive, so a ListInsightsMetricData window with StartTime equal to EndTime is
    refused, while the one-period window that follows it returns exactly its StartTime.
    """
    trail_api = ctx.client("cloudtrail")
    instant = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=10)
    query = {
        "EventSource": "cloudtrail.amazonaws.com",
        "EventName": "DescribeTrails",
        "InsightType": "ApiCallRateInsight",
        "Period": 60,
        "DataType": "FillWithZeros",
    }

    single = trail_api.list_insights_metric_data(
        **query, StartTime=instant, EndTime=instant + timedelta(minutes=1)
    )
    assert single["Timestamps"] == [instant], (
        f"a one-minute window from {instant.isoformat()} gave {single['Timestamps']!r}"
    )
    assert len(single["Values"]) == 1, f"the one-minute window held {single['Values']!r}"
    assert "NextToken" not in single, f"a one-point series returned a NextToken: {single!r}"

    got = _refused(
        lambda: trail_api.list_insights_metric_data(**query, StartTime=instant, EndTime=instant)
    )
    assert got == ("InvalidParameterException", "The start time must be before the end time."), (
        f"StartTime equal to EndTime was refused as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
