"""subnet-group-network-types-follow-its-subnets."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-network-types-follow-its-subnets"
GROUP = "subnet-groups"
SERVICES = ["memorydb"]

_VPC_CIDR = "10.91.0.0/16"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc_ipv6_block(ec2, vpc_id: str, ctx) -> ipaddress.IPv6Network:
    """The Amazon-provided /56 once its association reaches ``associated``."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(180.0, left - 120.0))
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        ready = [a["Ipv6CidrBlock"] for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
                 if a["Ipv6CidrBlockState"]["State"] == "associated"]
        if ready:
            return ipaddress.IPv6Network(ready[0])
        assert time.monotonic() < deadline, f"the VPC IPv6 block never associated: {vpc!r}"
        time.sleep(2)


def _converged(read, want, ctx):
    """Poll ``read()`` until it equals ``want`` or a bounded deadline passes; return the last value."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 120.0))
    while True:
        seen = read()
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _by_subnet(group: dict) -> dict:
    """Each member subnet's SupportedNetworkTypes as a set, keyed by subnet id."""
    return {s["Identifier"]: set(s["SupportedNetworkTypes"]) for s in group["Subnets"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subnet group's network types derive from its member subnets: an IPv4 subnet adds ipv4, a
    dual-stack one ipv4 and dual_stack, and replacing them with IPv6-native subnets leaves only ipv6.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/subnetgroups.ipv6.html
    """
    ec2 = ctx.client("ec2")
    mdb = ctx.client("memorydb")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    slash64 = list(_vpc_ipv6_block(ec2, vpc_id, ctx).subnets(new_prefix=64))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the Region lists fewer than two available zones: {zones!r}"

    def subnet(zone: str, **shape) -> str:
        sid = ec2.create_subnet(VpcId=vpc_id, AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
                                **shape)["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda i=sid: ec2.delete_subnet(SubnetId=i), "InvalidSubnetID.NotFound"))
        return sid

    plain = subnet(zones[0], CidrBlock="10.91.1.0/24")
    dual = subnet(zones[1], CidrBlock="10.91.2.0/24", Ipv6CidrBlock=str(slash64[1]))
    native_a = subnet(zones[0], Ipv6Native=True, Ipv6CidrBlock=str(slash64[2]))
    native_b = subnet(zones[1], Ipv6Native=True, Ipv6CidrBlock=str(slash64[3]))

    name = ctx.unique_name("sim2real-mdb-nettypes-").lower()
    created = mdb.create_subnet_group(SubnetGroupName=name, SubnetIds=[plain], Tags=label)["SubnetGroup"]
    ctx.on_cleanup(_teardown(lambda: mdb.delete_subnet_group(SubnetGroupName=name), "SubnetGroupNotFoundFault"))
    assert re.fullmatch(rf"arn:[^:]+:memorydb:{re.escape(ctx.region)}:{ctx.account}:subnetgroup/{name}",
                        created["ARN"]), f"subnet group ARN has the wrong form: {created['ARN']!r}"
    assert created["VpcId"] == vpc_id, f"subnet group placed in VPC {created['VpcId']!r}, not {vpc_id!r}"
    assert set(created["SupportedNetworkTypes"]) == {"ipv4"}, (
        f"an IPv4-only group reports {created['SupportedNetworkTypes']!r}")
    assert _by_subnet(created) == {plain: {"ipv4"}}, f"IPv4 subnet types {_by_subnet(created)!r}"

    widened = mdb.update_subnet_group(SubnetGroupName=name, SubnetIds=[plain, dual])["SubnetGroup"]
    assert set(widened["SupportedNetworkTypes"]) == {"ipv4", "dual_stack"}, (
        f"adding a dual-stack subnet left the group at {widened['SupportedNetworkTypes']!r}")
    assert _by_subnet(widened) == {plain: {"ipv4"}, dual: {"ipv4", "dual_stack"}}, (
        f"per-subnet types after adding the dual-stack subnet: {_by_subnet(widened)!r}")

    def described() -> tuple:
        group = mdb.describe_subnet_groups(SubnetGroupName=name)["SubnetGroups"][0]
        return set(group["SupportedNetworkTypes"]), _by_subnet(group)

    want = ({"ipv4", "dual_stack"}, {plain: {"ipv4"}, dual: {"ipv4", "dual_stack"}})
    read = _converged(described, want, ctx)
    assert read == want, f"DescribeSubnetGroups disagrees with the update: {read!r}"

    native = mdb.update_subnet_group(SubnetGroupName=name, SubnetIds=[native_a, native_b])["SubnetGroup"]
    assert set(native["SupportedNetworkTypes"]) == {"ipv6"}, (
        f"a group of IPv6-native subnets reports {native['SupportedNetworkTypes']!r}")
    assert _by_subnet(native) == {native_a: {"ipv6"}, native_b: {"ipv6"}}, (
        f"per-subnet types of the IPv6-native subnets: {_by_subnet(native)!r}")
    want = ({"ipv6"}, {native_a: {"ipv6"}, native_b: {"ipv6"}})
    again = _converged(described, want, ctx)
    assert again == want, f"DescribeSubnetGroups after the IPv6 replacement: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
