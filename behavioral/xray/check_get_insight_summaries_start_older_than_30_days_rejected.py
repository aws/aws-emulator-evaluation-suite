"""get-insight-summaries-start-older-than-30-days-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-insight-summaries-start-older-than-30-days-rejected"
GROUP = "insights"
SERVICES = ["xray"]

_DAY = 86400


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _drop_group(xr, name: str):
    def undo() -> None:
        try:
            xr.delete_group(GroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise

    return undo


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInsightSummaries looks back at most 30 days from now: a one-hour window starting 29 days
    ago is answered, and the same window starting 31 days ago is refused."""
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-i30-")[:32]
    xr.create_group(
        GroupName=name,
        FilterExpression='service("sim2real-lookback")',
        InsightsConfiguration={"InsightsEnabled": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_group(xr, name))

    now = time.time()
    inside = now - 29 * _DAY
    answered = xr.get_insight_summaries(GroupName=name, StartTime=inside, EndTime=inside + 3600)
    assert answered["InsightSummaries"] == [], (
        f"a window before the group existed held insights: {answered['InsightSummaries']!r}"
    )

    outside = now - 31 * _DAY
    got = _refusal(lambda: xr.get_insight_summaries(
        GroupName=name, StartTime=outside, EndTime=outside + 3600
    ))
    assert got == ("InvalidRequestException", "StartTime parameter cannot be earlier than 30 days ago"), (
        f"a window starting 31 days ago gave {got!r}"
    )

    recent = xr.get_insight_summaries(GroupName=name, StartTime=now - 3600, EndTime=now)
    assert recent["InsightSummaries"] == [], f"the last hour held insights: {recent['InsightSummaries']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
