"""list-insights-metric-data-minute-period-beyond-fifteen-days-rejected."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-minute-period-beyond-fifteen-days-rejected"
GROUP = "insights"
SERVICES = ["cloudtrail"]


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused call answers; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"one-minute datapoints older than 15 days were served: {answer!r}")


def _window(begin: datetime, minutes: int, period: int) -> dict:
    """A zero-filled call-rate query over ``minutes`` from ``begin`` at ``period`` seconds."""
    return {
        "EventSource": "cloudtrail.amazonaws.com",
        "EventName": "DescribeTrails",
        "InsightType": "ApiCallRateInsight",
        "StartTime": begin,
        "EndTime": begin + timedelta(minutes=minutes),
        "Period": period,
        "DataType": "FillWithZeros",
    }


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """One-minute Insights datapoints are kept 15 days: Period 60 is refused for a window 16 days
    back, Period 300 serves that same window, and Period 60 serves a window 14 days back.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_ListInsightsMetricData.html
    """
    trail_api = ctx.client("cloudtrail")
    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    aged = hour - timedelta(days=16)
    recent = hour - timedelta(days=14)

    kept = trail_api.list_insights_metric_data(**_window(recent, 10, 60))
    expected_recent = [recent + timedelta(minutes=k) for k in range(10)]
    assert kept["Timestamps"] == expected_recent, (
        f"Period 60 fourteen days back gave {kept['Timestamps']!r}, expected {expected_recent!r}"
    )

    got = _refused(lambda: trail_api.list_insights_metric_data(**_window(aged, 10, 60)))
    expected = (
        "InvalidParameterException",
        "The Period 60 is not available for this time range. "
        "Please specify a later StartTime to use this Period.",
    )
    assert got == expected, f"Period 60 sixteen days back was refused as {got!r}"

    coarse = trail_api.list_insights_metric_data(**_window(aged, 10, 300))
    expected_aged = [aged, aged + timedelta(minutes=5)]
    assert coarse["Timestamps"] == expected_aged, (
        f"Period 300 sixteen days back gave {coarse['Timestamps']!r}, expected {expected_aged!r}"
    )
    assert coarse["Values"] == [0.0, 0.0], (
        f"zero-filled five-minute points sixteen days back held {coarse['Values']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
