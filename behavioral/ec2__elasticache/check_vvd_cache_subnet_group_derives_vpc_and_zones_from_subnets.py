"""vvd-cache-subnet-group-derives-vpc-and-zones-from-subnets."""

from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "vvd-cache-subnet-group-derives-vpc-and-zones-from-subnets"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCacheSubnetGroup and DescribeCacheSubnetGroups both answer the VPC id, each subnet's
    zone and the ARN that ElastiCache derives from the EC2 subnets."""
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-csg-")
    net = _network(ctx, ec2, tag)
    made = _csg(ctx, ec, tag, net["subnets"])
    assert made["VpcId"] == net["vpc"], f"CreateCacheSubnetGroup answered VpcId {made['VpcId']!r}"
    placed = {s["SubnetId"]: s["AvailabilityZone"] for s in
              ec2.describe_subnets(SubnetIds=net["subnets"])["Subnets"]}
    arn = re.compile(rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}"
                     rf":subnetgroup:{re.escape(tag)}")
    assert (made["CacheSubnetGroupName"], made["CacheSubnetGroupDescription"]) == (
        tag, "storage app subnet group"), f"CreateCacheSubnetGroup answered {made!r}"
    echoed = {s["SubnetIdentifier"]: s["SubnetAvailabilityZone"]["Name"] for s in made["Subnets"]}
    assert echoed == placed, f"CreateCacheSubnetGroup answered {echoed!r}; EC2 placed {placed!r}"
    assert arn.fullmatch(made["ARN"]), f"CreateCacheSubnetGroup answered ARN {made['ARN']!r}"

    got = ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag)["CacheSubnetGroups"]
    assert len(got) == 1, f"describing {tag!r} returned {len(got)} groups"
    g = got[0]
    assert (g["CacheSubnetGroupName"], g["CacheSubnetGroupDescription"], g["VpcId"]) == (
        tag, "storage app subnet group", net["vpc"]), f"the group reads {g!r}"
    derived = {s["SubnetIdentifier"]: s["SubnetAvailabilityZone"]["Name"] for s in g["Subnets"]}
    assert derived == placed, f"ElastiCache derived zones {derived!r}; EC2 placed {placed!r}"
    assert sorted(derived.values()) == sorted(net["zones"]), f"the group spans {derived!r}"
    assert g["SupportedNetworkTypes"] == ["ipv4"], f"an IPv4-only VPC yields {g['SupportedNetworkTypes']!r}"
    assert all(s["SupportedNetworkTypes"] == ["ipv4"] for s in g["Subnets"]), f"per-subnet types: {g['Subnets']!r}"
    assert g["ARN"].endswith(f":subnetgroup:{tag}"), f"the group ARN is {g['ARN']!r}"
    assert g["ARN"] == made["ARN"], f"described ARN {g['ARN']!r}, created ARN {made['ARN']!r}"


def _network(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16", n: int = 2) -> dict:
    """The trajectory's network: a /16 VPC and one /24 per zone in the first n available zones."""
    vpc = _vpc(ctx, ec2, tag, cidr)
    zones = _azs(ec2, n)
    base = cidr.rsplit(".", 2)[0]
    subs = [_subnet(ctx, ec2, vpc, f"{base}.{i}.0/24", az, tag)["SubnetId"]
            for i, az in enumerate(zones, start=1)]
    return {"vpc": vpc, "zones": zones, "subnets": subs}


def _csg(ctx, ec, name: str, subnets: list[str], desc: str = "storage app subnet group") -> dict:
    out = ec.create_cache_subnet_group(CacheSubnetGroupName=name, CacheSubnetGroupDescription=desc,
                                       SubnetIds=subnets)["CacheSubnetGroup"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name),
        f"cache subnet group {name}", "CacheSubnetGroupNotFoundFault", "CacheSubnetGroupInUse"))
    return out


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str, not_found: str, busy: str = "DependencyViolation") -> None:
    """One teardown call, retried while the busy code says a dependency drains; the resource's
    own not-found code means it is gone; any other error, or a dependency that never clears,
    raises."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except ClientError as exc:
            last = exc
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != busy:
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what}: {last}")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                          "InvalidVpcID.NotFound"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}",
                                          "InvalidSubnetID.NotFound"))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
