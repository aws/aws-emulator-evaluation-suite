"""network-insights-path-client-token-replay-returns-the-first-path."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-insights-path-client-token-replay-returns-the-first-path"
GROUP = "reachability-analyzer"
SERVICES = ["ec2"]

_MISMATCH = (
    "The request has the same client token as a previous request, "
    "but the request parameters are not the same."
)


def _shaped(value: str, prefix: str) -> None:
    """Assert ``value`` is an EC2 id: ``<prefix>-`` followed by 8 to 17 lowercase hex digits."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"an id of shape {value[:len(prefix) + 1]!r}... is not of the {prefix}- form")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _paths_from(ec2, source: str) -> dict[str, dict]:
    """Every path whose source is ``source``, keyed by id, across all pages."""
    found: dict[str, dict] = {}
    for page in ec2.get_paginator("describe_network_insights_paths").paginate(
            Filters=[{"Name": "source", "Values": [source]}]):
        for path in page["NetworkInsightsPaths"]:
            found[path["NetworkInsightsPathId"]] = path
    return found


def _settled(read, want_ids: set[str], budget_s: float = 60.0) -> dict[str, dict]:
    """Poll ``read()`` until its keys equal ``want_ids``; raise with the last keys otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if set(seen) == want_ids:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"listing held {len(seen)} path(s), expected exactly {len(want_ids)}")
        time.sleep(2)


def _ports(path: dict) -> tuple[int, int]:
    rng = path["FilterAtSource"]["DestinationPortRange"]
    return rng["FromPort"], rng["ToPort"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Repeating CreateNetworkInsightsPath with one ClientToken returns the first path and adds none;
    the token with other parameters is IdempotentParameterMismatch, while a new token adds a path.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-nipidem-")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind,
                 "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    _shaped(igw_id, "igw")

    def create(token: str, port: int) -> dict:
        return ec2.create_network_insights_path(
            Source=igw_id, Protocol="tcp", ClientToken=token,
            FilterAtSource={"DestinationAddress": "10.93.1.10",
                            "DestinationPortRange": {"FromPort": port, "ToPort": port}},
            TagSpecifications=spec("network-insights-path"),
        )["NetworkInsightsPath"]

    token = str(uuid.uuid4())
    first = create(token, 443)
    first_id = first["NetworkInsightsPathId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=first_id),
        "InvalidNetworkInsightsPathId.NotFound"))
    _shaped(first_id, "nip")

    replay = create(token, 443)
    assert replay["NetworkInsightsPathId"] == first_id, "the replayed token minted a second path id"
    assert replay["CreatedDate"] == first["CreatedDate"], (
        f"the replay reports creation at {replay['CreatedDate']!r}, "
        f"the first call at {first['CreatedDate']!r}")

    listed = _settled(lambda: _paths_from(ec2, igw_id), {first_id})
    assert _ports(listed[first_id]) == (443, 443), (
        f"the stored path has ports {_ports(listed[first_id])!r}, expected (443, 443)")

    got = _refusal(lambda: create(token, 80))
    assert got == ("IdempotentParameterMismatch", _MISMATCH), f"changed parameters gave {got!r}"
    unchanged = _paths_from(ec2, igw_id)
    assert set(unchanged) == {first_id}, f"the refused call left {len(unchanged)} path(s)"
    assert _ports(unchanged[first_id]) == (443, 443), (
        f"the refused call changed the stored ports to {_ports(unchanged[first_id])!r}")

    other = create(str(uuid.uuid4()), 80)
    other_id = other["NetworkInsightsPathId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=other_id),
        "InvalidNetworkInsightsPathId.NotFound"))
    _shaped(other_id, "nip")
    assert other_id != first_id, "a fresh token returned the existing path"
    both = _settled(lambda: _paths_from(ec2, igw_id), {first_id, other_id})
    assert _ports(both[other_id]) == (80, 80), f"the new path has ports {_ports(both[other_id])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
