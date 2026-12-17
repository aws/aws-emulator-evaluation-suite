"""cluster-subnet-group-with-subnets-of-two-vpcs-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-subnet-group-with-subnets-of-two-vpcs-rejected"
GROUP = "networking"
SERVICES = ["ec2", "redshift"]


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


def _settle(fn, missing: str) -> None:
    """Delete, waiting out DependencyViolation from a just-deleted subnet group (10 attempts)."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _vpc_and_subnet(ctx, ec2, name: str, cidr: str, subnet_cidr: str) -> tuple[str, str]:
    spec = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": spec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _settle(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": spec}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _settle(lambda: ec2.delete_subnet(SubnetId=sub),
                                   "InvalidSubnetID.NotFound"))
    return vpc, sub


def _group_code(rs, name: str) -> str:
    try:
        rs.describe_cluster_subnet_groups(ClusterSubnetGroupName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateClusterSubnetGroup refuses subnets from two different VPCs and creates nothing,
    while subnets of one VPC form a group that reports that VPC.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/working-with-cluster-subnet-groups.html
    """
    ec2 = ctx.client("ec2")
    rs = ctx.client("redshift")
    base = ctx.unique_name("sim2real-xsvc-rssg-")
    vpc_a, sub_a = _vpc_and_subnet(ctx, ec2, f"{base}-a", "10.75.0.0/16", "10.75.1.0/24")
    _, sub_b = _vpc_and_subnet(ctx, ec2, f"{base}-b", "10.76.0.0/16", "10.76.1.0/24")
    sub_a2 = ec2.create_subnet(VpcId=vpc_a, CidrBlock="10.75.2.0/24", TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _settle(lambda: ec2.delete_subnet(SubnetId=sub_a2),
                                   "InvalidSubnetID.NotFound"))

    good = f"{base}-one"
    made = rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=good, Description="sim2real subnets of one VPC",
        SubnetIds=[sub_a, sub_a2], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ClusterSubnetGroup"]
    ctx.on_cleanup(_teardown(lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=good),
                             "ClusterSubnetGroupNotFoundFault"))
    read = rs.describe_cluster_subnet_groups(ClusterSubnetGroupName=good)["ClusterSubnetGroups"][0]
    assert read["VpcId"] == vpc_a == made["VpcId"], (
        f"the one-VPC group reports VPC {read['VpcId']!r}, expected the subnets' own"
    )
    assert sorted(s["SubnetIdentifier"] for s in read["Subnets"]) == sorted([sub_a, sub_a2]), (
        f"the one-VPC group lists {[s['SubnetIdentifier'] for s in read['Subnets']]!r}"
    )

    bad = f"{base}-two"
    pair = sorted([sub_a, sub_b])
    try:
        leaked = rs.create_cluster_subnet_group(
            ClusterSubnetGroupName=bad, Description="sim2real subnets of two VPCs",
            SubnetIds=pair, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(
            lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=bad),
            "ClusterSubnetGroupNotFoundFault"))
        raise AssertionError(f"a group spanning two VPCs was created: {leaked['ClusterSubnetGroup']!r}")
    want = ("InvalidSubnet", f"Input subnet {pair[0]} and {pair[1]} are not in common VPC.")
    assert got == want, f"subnets of two VPCs answered {got!r}, expected {want!r}"
    absent = _group_code(rs, bad)
    assert absent == "ClusterSubnetGroupNotFoundFault", f"the refused group reads as {absent!r}"

    # Restore: the second subnet replaced by one of the first VPC makes the same name valid.
    fixed = rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=bad, Description="sim2real subnets of two VPCs",
        SubnetIds=[sub_a, sub_a2], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ClusterSubnetGroup"]
    ctx.on_cleanup(_teardown(lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=bad),
                             "ClusterSubnetGroupNotFoundFault"))
    assert fixed["VpcId"] == vpc_a, f"the corrected group reports VPC {fixed['VpcId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
