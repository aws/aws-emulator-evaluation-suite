"""list-insights-metric-data-unissued-next-token-rejected."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-unissued-next-token-rejected"
GROUP = "insights"
SERVICES = ["cloudtrail"]

_FORGED = "Zm9yZ2VkLWN1cnNvcg"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a NextToken the service never issued was accepted: {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListInsightsMetricData refuses a NextToken it never issued, while the same query with no
    token and with the token it did issue both succeed.
    """
    ct = ctx.client("cloudtrail")
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=5)
    query = {
        "EventSource": "cloudtrail.amazonaws.com",
        "EventName": "GetTrailStatus",
        "InsightType": "ApiCallRateInsight",
        "StartTime": end - timedelta(minutes=4),
        "EndTime": end,
        "Period": 60,
        "DataType": "FillWithZeros",
        "MaxResults": 2,
    }

    first = ct.list_insights_metric_data(**query)
    assert len(first["Timestamps"]) == 2, (
        f"the first page of a 4-point series held {len(first['Timestamps'])} timestamps, expected 2"
    )
    issued = first.get("NextToken")
    assert issued, f"a 4-point series paged by 2 returned no NextToken: {first!r}"

    got = _refusal(lambda: ct.list_insights_metric_data(**query, NextToken=_FORGED))
    expected = ("InvalidParameterException", f"NextToken could not be deserialized: {_FORGED}")
    assert got == expected, (
        f"a NextToken never issued was refused as {got!r}"
    )

    second = ct.list_insights_metric_data(**query, NextToken=issued)
    assert len(second["Timestamps"]) == 2, (
        f"the issued NextToken returned {len(second['Timestamps'])} timestamps, expected 2"
    )
    assert not set(second["Timestamps"]) & set(first["Timestamps"]), (
        f"the second page {second['Timestamps']!r} repeats the first {first['Timestamps']!r}"
    )
    assert "NextToken" not in second, (
        f"the last page of a 4-point series still carried a NextToken: {second.get('NextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
