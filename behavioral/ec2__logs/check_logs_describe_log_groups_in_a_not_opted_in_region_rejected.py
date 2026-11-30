"""logs-describe-log-groups-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logs-describe-log-groups-in-a-not-opted-in-region-rejected"
GROUP = "log-group-inventory-region-sweep"
SERVICES = ["ec2", "logs"]

_TOKEN_REFUSAL = ("UnrecognizedClientException", "The security token included in the request is invalid.")


def _names_with_prefix(logs, prefix: str) -> list:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
    return [g["logGroupName"] for page in pages for g in page["logGroups"]]


def _forget_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeLogGroups in a Region the account has not opted in to is refused, and in particular
    does not show a log group that exists in another Region; at home the same call lists it.
    """
    offered = ctx.client("ec2").describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"]
    candidates = sorted({r["RegionName"] for r in offered} - {ctx.region})
    assert candidates, f"DescribeRegions lists no not-opted-in Region besides {ctx.region!r}"
    elsewhere = candidates[-1]

    logs = ctx.client("logs")
    group = "/sim2real/" + ctx.unique_name("logs-optin-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": group})
    ctx.on_cleanup(lambda g=group: _forget_group(logs, g))
    assert _names_with_prefix(logs, group) == [group], (
        f"DescribeLogGroups(logGroupNamePrefix) in {ctx.region} listed {_names_with_prefix(logs, group)!r}")

    try:
        reply = ctx.client("logs", region=elsewhere).describe_log_groups(logGroupNamePrefix=group)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        shown = [g.get("logGroupName") for g in reply.get("logGroups", [])]
        raise AssertionError(f"DescribeLogGroups in the not-opted-in Region {elsewhere!r} answered, listing {shown!r}")
    assert got == _TOKEN_REFUSAL, f"DescribeLogGroups in {elsewhere!r} was refused with {got!r}, expected {_TOKEN_REFUSAL!r}"

    assert _names_with_prefix(logs, group) == [group], f"after the refusal {ctx.region} no longer lists {group!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
