"""subnet-group-spanning-two-vpcs-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-spanning-two-vpcs-rejected"
GROUP = "subnet-groups"
SERVICES = ["memorydb"]


def _refused(call):
    """The (code, message) of a refused call; an accepted one fails, quoting the response."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {resp!r}")


def _swallow(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _network(ctx, ec2, cidr: str, zone: str, label: str):
    """A tagged VPC with one subnet in ``zone``; both are deleted at cleanup."""
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned the VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr.replace("0.0/16", "1.0/24"),
                               AvailabilityZone=zone, TagSpecifications=[
                                   {"ResourceType": "subnet", "Tags": marks}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                            "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned the SubnetId {subnet!r}"
    )
    return vpc, subnet


def _two_vpc_refusals(sub_a: str, sub_b: str):
    """The InvalidSubnet refusal naming both subnets; AWS lists the pair in either order."""
    return {("InvalidSubnet", f"Subnets {x} and {y} are not in the same VPC.")
            for x, y in ((sub_a, sub_b), (sub_b, sub_a))}


def _members(m, group: str):
    g = m.describe_subnet_groups(SubnetGroupName=group)["SubnetGroups"][0]
    return g["VpcId"], {s["Identifier"] for s in g["Subnets"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet group holds subnets of one VPC: CreateSubnetGroup and UpdateSubnetGroup refuse a set
    spanning two VPCs, nothing is created, and the existing group keeps its original subnet.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/subnetgroups.html
    """
    ec2 = ctx.client("ec2")
    m = ctx.client("memorydb")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available availability zone"
    base = ctx.unique_name("sim2real-sgvpc-").lower()
    vpc_a, sub_a = _network(ctx, ec2, "10.61.0.0/16", zones[0], base + "-a")
    _, sub_b = _network(ctx, ec2, "10.62.0.0/16", zones[0], base + "-b")

    group = base
    made = m.create_subnet_group(SubnetGroupName=group, SubnetIds=[sub_a],
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["SubnetGroup"]
    ctx.on_cleanup(_swallow(lambda g=group: m.delete_subnet_group(SubnetGroupName=g),
                            "SubnetGroupNotFoundFault"))
    assert made["VpcId"] == vpc_a, "the one-VPC group reports a VpcId other than its subnet's"

    split = base + "-split"
    ctx.on_cleanup(_swallow(lambda g=split: m.delete_subnet_group(SubnetGroupName=g),
                            "SubnetGroupNotFoundFault"))
    got = _refused(lambda: m.create_subnet_group(SubnetGroupName=split, SubnetIds=[sub_a, sub_b]))
    assert got in _two_vpc_refusals(sub_a, sub_b), f"creating a two-VPC subnet group gave {got!r}"
    absent = _refused(lambda: m.describe_subnet_groups(SubnetGroupName=split))
    assert absent == ("SubnetGroupNotFoundFault", f"Subnet group {split} not found."), (
        f"the refused two-VPC group reads as {absent!r}"
    )

    got = _refused(lambda: m.update_subnet_group(SubnetGroupName=group, SubnetIds=[sub_a, sub_b]))
    assert got in _two_vpc_refusals(sub_a, sub_b), f"widening the group across two VPCs gave {got!r}"
    vpc_now, subnets_now = _members(m, group)
    assert vpc_now == vpc_a, "after the refused update the group reports a different VpcId"
    assert subnets_now == {sub_a}, (
        f"after the refused update the group holds {len(subnets_now)} subnet(s), "
        f"original subnet kept: {sub_a in subnets_now}, other VPC's subnet added: {sub_b in subnets_now}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
