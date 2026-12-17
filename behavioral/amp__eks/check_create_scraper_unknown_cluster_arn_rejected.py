"""create-scraper-unknown-cluster-arn-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-scraper-unknown-cluster-arn-rejected"
GROUP = "cluster-association"
SERVICES = ["amp", "eks"]

_ARN_RULE = (
    "Invalid source.eksConfiguration.clusterArn: Member must satisfy regular expression "
    "pattern: arn:aws[-a-z]*:eks:[-a-z0-9]+:[0-9]{12}:cluster/.+"
)

# A minimal configuration that uses only the Kubernetes service discovery a collector supports.
_SCRAPE_YAML = (
    "global:\n"
    "  scrape_interval: 60s\n"
    "scrape_configs:\n"
    "  - job_name: pod-metrics\n"
    "    kubernetes_sd_configs:\n"
    "      - role: pod\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {got!r}")


def _await_workspace_active(amp, workspace_id: str, budget_s: float) -> None:
    """Poll the workspace until it reports ACTIVE, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        code = amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"]
        if code == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace still {code!r} after {budget_s:.0f}s")
        time.sleep(2)


def _scrapers_for(amp, workspace_arn: str) -> list[str]:
    """Ids of every scraper whose destination is ``workspace_arn``, across all pages."""
    ids: list[str] = []
    pages = amp.get_paginator("list_scrapers").paginate(filters={"destinationArn": [workspace_arn]})
    for page in pages:
        ids.extend(s["scraperId"] for s in page["scrapers"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A scraper names its cluster by EKS cluster ARN: a value that is no cluster ARN fails the
    pattern, and a well-formed ARN is resolved by name through EKS, whose not-found AMP relays.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/AMP-collector-how-to.html
    """
    ec2 = ctx.client("ec2")
    amp = ctx.client("amp")
    eks = ctx.client("eks")
    mark = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.47.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": mark}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"VPC id has an unexpected form: {vpc_id!r}"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"a collector needs subnets in two zones; the Region offers {zones!r}"
    subnet_ids: list[str] = []
    for octet, zone in ((10, zones[0]), (20, zones[1])):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.47.{octet}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda sid=subnet_id: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound")
        )
        assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"subnet id has an unexpected form: {subnet_id!r}"
        subnet_ids.append(subnet_id)

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-scrape-"),
        Description="sim2real collector network",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": mark}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"security group id has an unexpected form: {group_id!r}"

    workspace = amp.create_workspace(
        alias=ctx.unique_name("sim2real-xsvc-scrape-"), tags={"sim2real": CHECK}
    )
    workspace_id, workspace_arn = workspace["workspaceId"], workspace["arn"]
    ctx.on_cleanup(
        _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", workspace_id), (
        f"workspace id has an unexpected form: {workspace_id!r}"
    )
    assert workspace_arn == f"arn:{workspace_arn.split(':')[1]}:aps:{ctx.region}:{ctx.account}:workspace/{workspace_id}", (
        f"workspace ARN has an unexpected form: {workspace_arn!r}"
    )
    left = ctx.time_left()
    left = 600.0 if left is None else left
    _await_workspace_active(amp, workspace_id, max(5.0, min(300.0, left - 120.0)))

    partition = workspace_arn.split(":")[1]
    cluster = ctx.unique_name("sim2real-xsvc-nocluster-")
    cluster_arn = f"arn:{partition}:eks:{ctx.region}:{ctx.account}:cluster/{cluster}"
    blob = base64.b64encode(_SCRAPE_YAML.encode())

    def create(source_arn: str):
        def call():
            made = amp.create_scraper(
                scrapeConfiguration={"configurationBlob": blob},
                source={"eksConfiguration": {"clusterArn": source_arn, "subnetIds": subnet_ids, "securityGroupIds": [group_id]}},
                destination={"ampConfiguration": {"workspaceArn": workspace_arn}},
                tags={"sim2real": CHECK},
            )
            ctx.on_cleanup(
                _teardown(lambda sid=made["scraperId"]: amp.delete_scraper(scraperId=sid), "ResourceNotFoundException")
            )
            return made

        return call

    # EKS itself has no cluster of that name: the read AMP's lookup must agree with.
    eks_code, eks_msg = _refusal(lambda: eks.describe_cluster(name=cluster))
    assert (eks_code, eks_msg) == ("ResourceNotFoundException", f"No cluster found for name: {cluster}."), (
        f"EKS answered {(eks_code, eks_msg)!r} for a cluster that was never created"
    )

    # An ARN of another resource type (the workspace) is no cluster ARN at all.
    got = _refusal(create(workspace_arn))
    assert got == ("ValidationException", _ARN_RULE), f"a workspace ARN as the source gave {got!r}"

    # A well-formed cluster ARN passes the pattern and is resolved by its name through EKS.
    code, msg = _refusal(create(cluster_arn))
    head = f"{eks_msg} (Service: Eks, Status Code: 404, Request ID: "
    tail = ") (SDK Attempt Count: 1)"
    assert code == "ValidationException" and msg.startswith(head) and msg.endswith(tail), (
        f"an absent cluster's ARN gave {(code, msg)!r}; expected ValidationException relaying {eks_msg!r}"
    )

    leaked = _scrapers_for(amp, workspace_arn)
    assert leaked == [], f"refused requests still left {len(leaked)} scraper(s) on the workspace"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
