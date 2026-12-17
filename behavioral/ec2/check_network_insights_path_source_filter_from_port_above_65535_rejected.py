"""network-insights-path-source-filter-from-port-above-65535-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-insights-path-source-filter-from-port-above-65535-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_MAX_PORT = 65535
_DESTINATION = "198.51.100.10"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the path to be refused, it returned {answer!r}")


def _paths_marked(ec2, marker: str) -> set[str]:
    """Ids of the paths tagged with this attempt's ``marker``, across all pages."""
    ids: set[str] = set()
    kwargs = {"Filters": [{"Name": "tag:sim2real-attempt", "Values": [marker]}]}
    while True:
        page = ec2.describe_network_insights_paths(**kwargs)
        ids |= {p["NetworkInsightsPathId"] for p in page["NetworkInsightsPaths"]}
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A path whose FilterAtSource destination FromPort is 65536 is refused and nothing is created,
    while the same path at FromPort 65535, the documented maximum, is accepted and kept.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RequestFilterPortRange.html
    """
    ec2 = ctx.client("ec2")
    igw_tags = [{"Key": "sim2real", "Value": CHECK},
                {"Key": "Name", "Value": ctx.unique_name("sim2real-nip-igw-")}]
    igw_id = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": igw_tags}
    ])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
        "InvalidInternetGatewayID.NotFound",
    ))
    assert re.fullmatch(r"igw-[0-9a-f]{8,17}", igw_id), f"gateway id {igw_id!r} is malformed"

    def create(from_port: int, marker: str):
        return ec2.create_network_insights_path(
            Source=igw_id,
            Protocol="tcp",
            FilterAtSource={
                "DestinationAddress": _DESTINATION,
                "DestinationPortRange": {"FromPort": from_port, "ToPort": _MAX_PORT},
            },
            TagSpecifications=[{"ResourceType": "network-insights-path", "Tags": [
                {"Key": "sim2real", "Value": CHECK},
                {"Key": "sim2real-attempt", "Value": marker},
            ]}],
        )

    at_limit = ctx.unique_name("sim2real-nip-max-")
    path = create(_MAX_PORT, at_limit)["NetworkInsightsPath"]
    path_id = path["NetworkInsightsPathId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=path_id),
        "InvalidNetworkInsightsPathId.NotFound",
    ))
    assert re.fullmatch(r"nip-[0-9a-f]{8,17}", path_id), f"path id {path_id!r} is malformed"
    port_range = path["FilterAtSource"]["DestinationPortRange"]
    assert port_range == {"FromPort": 65535, "ToPort": 65535}, (
        f"the accepted path echoed destination port range {port_range!r}, expected 65535-65535"
    )

    over = ctx.unique_name("sim2real-nip-over-")
    code, message = _refusal(lambda: create(_MAX_PORT + 1, over))
    expected = (
        "FilterAtSource.DestinationPortRange "
        f"(FilterPortRange(fromPort={_MAX_PORT + 1}, toPort={_MAX_PORT})) is not valid"
    )
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"FromPort 65536 answered {code!r}: {message!r}"
    )

    kept = _until(lambda: _paths_marked(ec2, at_limit), lambda got: path_id in got,
                  "the accepted path visible by its tag")
    assert kept == {path_id}, f"paths tagged for the accepted attempt are {sorted(kept)!r}"
    refused = _paths_marked(ec2, over)
    assert refused == set(), f"the refused attempt left paths {sorted(refused)!r}"

    read = ec2.describe_network_insights_paths(NetworkInsightsPathIds=[path_id])
    stored = [p["FilterAtSource"]["DestinationPortRange"] for p in read["NetworkInsightsPaths"]]
    assert stored == [{"FromPort": 65535, "ToPort": 65535}], (
        f"the stored path's destination port range reads back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
