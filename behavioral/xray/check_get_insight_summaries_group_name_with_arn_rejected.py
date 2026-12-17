"""get-insight-summaries-group-name-with-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-insight-summaries-group-name-with-arn-rejected"
GROUP = "insights"
SERVICES = ["xray"]

_EITHER = "Provide either GroupName or GroupARN"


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInsightSummaries addresses its group by GroupName or by GroupARN alone; naming both, even
    the same group, is refused, and once the group is deleted either form answers Group not found."""
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-isg-")[:32]
    group = xr.create_group(
        GroupName=name,
        FilterExpression='service("sim2real-insight-scope")',
        InsightsConfiguration={"InsightsEnabled": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Group"]
    ctx.on_cleanup(_drop_group(xr, name))
    arn = group["GroupARN"]
    assert arn.startswith(f"arn:aws:xray:{ctx.region}:{ctx.account}:group/{name}/"), (
        f"CreateGroup returned an ARN of unexpected shape for the group {name!r}"
    )

    end = time.time()
    window = {"StartTime": end - 3600, "EndTime": end}
    by_name = xr.get_insight_summaries(GroupName=name, **window)
    by_arn = xr.get_insight_summaries(GroupARN=arn, **window)
    assert by_name["InsightSummaries"] == [] and by_arn["InsightSummaries"] == [], (
        f"a new group's insights: by name {by_name['InsightSummaries']!r}, by ARN {by_arn['InsightSummaries']!r}"
    )

    got = _refusal(lambda: xr.get_insight_summaries(GroupName=name, GroupARN=arn, **window))
    assert got == ("InvalidRequestException", _EITHER), (
        f"naming the group by both GroupName and GroupARN gave {got!r}"
    )

    xr.delete_group(GroupName=name)
    gone = ("InvalidRequestException", f"Group not found: {name}")
    got = _refusal(lambda: xr.get_insight_summaries(GroupARN=arn, **window))
    assert got == gone, f"insight summaries by the deleted group's ARN gave {got!r}"
    got = _refusal(lambda: xr.get_insight_summaries(GroupName=name, **window))
    assert got == gone, f"insight summaries by the deleted group's name gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
