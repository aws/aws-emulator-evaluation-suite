"""subnet-group-reports-vpc-zones-and-network-types-of-its-ec2-subnets."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-reports-vpc-zones-and-network-types-of-its-ec2-subnets"
GROUP = "subnet-groups"
SERVICES = ["ec2", "memorydb"]


def _teardown(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _ipv6_block(ec2, vpc_id: str, budget_s: float) -> ipaddress.IPv6Network:
    """The VPC's Amazon-provided IPv6 block, once its association completes."""
    deadline = time.monotonic() + budget_s
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        sets = vpc.get("Ipv6CidrBlockAssociationSet", [])
        done = [a for a in sets if a["Ipv6CidrBlockState"]["State"] == "associated"]
        if done:
            return ipaddress.IPv6Network(done[0]["Ipv6CidrBlock"])
        if time.monotonic() > deadline:
            raise AssertionError(f"the VPC's IPv6 block never associated: {sets!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subnet group takes its VpcId and each subnet's zone from EC2, and derives the network
    types it supports from whether each EC2 subnet is IPv4-only, dual-stack or IPv6-only.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/subnetgroups.ipv6.html
    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/subnetgroups.html
    """
    ec2 = ctx.client("ec2")
    mdb = ctx.client("memorydb")
    base = ctx.unique_name("sim2real-xsvc-sng-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the Region offers fewer than two available zones: {zones!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tagged("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    left = ctx.time_left()
    six = list(_ipv6_block(ec2, vpc_id, 120.0 if left is None else max(5.0, min(120.0, left - 120)))
               .subnets(new_prefix=64))

    def _subnet(label: str, zone: str, **shape) -> str:
        sid = ec2.create_subnet(VpcId=vpc_id, AvailabilityZone=zone,
                                TagSpecifications=_tagged("subnet", f"{base}-{label}"),
                                **shape)["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        return sid

    v4 = _subnet("v4", zones[0], CidrBlock="10.42.1.0/24")
    dual = _subnet("dual", zones[1], CidrBlock="10.42.2.0/24", Ipv6CidrBlock=str(six[1]))
    v6 = _subnet("v6", zones[0], Ipv6Native=True, Ipv6CidrBlock=str(six[2]))
    ec2_zone = {s["SubnetId"]: s["AvailabilityZone"]
                for s in ec2.describe_subnets(SubnetIds=[v4, dual, v6])["Subnets"]}

    def _group(label: str, subnets: list[str]) -> dict:
        name = f"{base}-{label}"
        made = mdb.create_subnet_group(SubnetGroupName=name, SubnetIds=subnets,
                                       Description="sim2real network types",
                                       Tags=[{"Key": "sim2real", "Value": CHECK}])["SubnetGroup"]
        ctx.on_cleanup(_teardown(lambda n=name: mdb.delete_subnet_group(SubnetGroupName=n),
                                 "SubnetGroupNotFoundFault"))
        return mdb.describe_subnet_groups(SubnetGroupName=made["Name"])["SubnetGroups"][0]

    expected = {
        "v4": ([v4], {"ipv4"}),
        "dual": ([dual], {"ipv4", "dual_stack"}),
        "v6": ([v6], {"ipv6"}),
        "mixed": ([v4, dual], {"ipv4", "dual_stack"}),
    }
    per_subnet = {v4: {"ipv4"}, dual: {"ipv4", "dual_stack"}, v6: {"ipv6"}}
    for label, (subnets, types) in expected.items():
        group = _group(label, subnets)
        assert group["VpcId"] == vpc_id, f"group {label} reports VpcId {group['VpcId']!r}"
        got = {s["Identifier"]: s for s in group["Subnets"]}
        assert set(got) == set(subnets), f"group {label} lists subnets {sorted(got)!r}"
        for sid, entry in got.items():
            zone = entry["AvailabilityZone"]["Name"]
            assert zone == ec2_zone[sid], (
                f"group {label} puts its subnet in {zone!r}, EC2 says {ec2_zone[sid]!r}")
            kinds = set(entry.get("SupportedNetworkTypes", []))
            assert kinds == per_subnet[sid], (
                f"group {label} reports subnet network types {sorted(kinds)!r}, "
                f"expected {sorted(per_subnet[sid])!r}")
        kinds = set(group.get("SupportedNetworkTypes", []))
        assert kinds == types, (
            f"group {label} supports {sorted(kinds)!r}, expected {sorted(types)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
