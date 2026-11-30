"""vvd-modify-cache-subnet-group-replaces-subnets-and-rederives-zones."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-modify-cache-subnet-group-replaces-subnets-and-rederives-zones"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyCacheSubnetGroup replaces the subnet list and re-derives each one's zone from EC2,
    while a within-VPC modify leaves VpcId and the description untouched.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-mod-")
    net = _network(ctx, ec2, tag, n=3)
    a, b, c = net["subnets"]
    first = _csg(ctx, ec, tag, [a])
    assert [s["SubnetIdentifier"] for s in first["Subnets"]] == [a], f"the group starts as {first['Subnets']!r}"

    out = ec.modify_cache_subnet_group(CacheSubnetGroupName=tag, SubnetIds=[b, c])["CacheSubnetGroup"]
    assert sorted(s["SubnetIdentifier"] for s in out["Subnets"]) == sorted([b, c]), (
        f"ModifyCacheSubnetGroup answered {out['Subnets']!r}"
    )
    g = ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag)["CacheSubnetGroups"][0]
    derived = {s["SubnetIdentifier"]: s["SubnetAvailabilityZone"]["Name"] for s in g["Subnets"]}
    assert derived == {b: net["zones"][1], c: net["zones"][2]}, (
        f"after the modify the group derives {derived!r}; EC2 placed b,c in {net['zones'][1:]!r}"
    )
    assert (g["VpcId"], g["CacheSubnetGroupDescription"]) == (net["vpc"], "storage app subnet group"), (
        f"the modify changed VpcId/description to {g['VpcId']!r}/{g['CacheSubnetGroupDescription']!r}"
    )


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
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name), ("CacheSubnetGroupNotFoundFault",)))
    return out


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, not_found: tuple[str, ...], *, attempts: int = 40, interval_s: float = 5.0) -> None:
    """Delete, retried while a dependency drains; a failure that is not the resource's own
    not-found code raises."""
    for attempt in range(attempts):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code") or ""
            if code in not_found:
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(interval_s)


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), ("InvalidVpcID.NotFound",)))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), ("InvalidSubnetID.NotFound",)))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
