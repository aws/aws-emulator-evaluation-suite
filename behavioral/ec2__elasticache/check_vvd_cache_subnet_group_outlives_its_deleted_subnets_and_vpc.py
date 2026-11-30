"""vvd-cache-subnet-group-outlives-its-deleted-subnets-and-vpc."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-cache-subnet-group-outlives-its-deleted-subnets-and-vpc"
GROUP = "cache-network"
SERVICES = ["ec2", "elasticache"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """EC2 deletes subnets and a VPC a cache subnet group still names; the group survives, emptied,
    keeping its name and dangling VpcId while its subnet list and network types re-derive as EMPTY.
    """
    ec2, ec = ctx.client("ec2"), ctx.client("elasticache")
    tag = ctx.unique_name("sim2real-vvd-orph-")
    net = _network(ctx, ec2, tag)
    made = _csg(ctx, ec, tag, net["subnets"])
    assert len(made["Subnets"]) == 2, f"the group starts with {made['Subnets']!r}"

    for sid in net["subnets"]:
        ec2.delete_subnet(SubnetId=sid)
    ec2.delete_vpc(VpcId=net["vpc"])
    code, message = _absent(lambda: ec2.describe_vpcs(VpcIds=[net["vpc"]]))
    assert (code, message) == ("InvalidVpcID.NotFound", f"The vpc ID '{net['vpc']}' does not exist"), (
        f"the VPC still resolves after its delete ({code!r}, {message!r})"
    )

    g = _poll(lambda: ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag)["CacheSubnetGroups"][0],
              lambda x: x["Subnets"] == [], timeout_s=120.0,
              description="the group's subnet list re-derived as empty")
    assert (g["CacheSubnetGroupName"], g["VpcId"], g["Subnets"]) == (tag, net["vpc"], []), (
        f"the orphaned group reads {g!r}"
    )
    assert g["SupportedNetworkTypes"] == [], f"the orphan's network types are {g['SupportedNetworkTypes']!r}"
    ec.delete_cache_subnet_group(CacheSubnetGroupName=tag)
    code, message = _absent(lambda: ec.describe_cache_subnet_groups(CacheSubnetGroupName=tag))
    assert (code, message) == ("CacheSubnetGroupNotFoundFault", f"Cache subnet group {tag} not found."), (
        f"the orphan still describes after its delete ({code!r}, {message!r})"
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
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name), f"cache subnet group {name}"))
    return out


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; raises if the resource survives."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except Exception as exc:
            last = exc
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if "DependencyViolation" not in text and "InUse" not in text:
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what}: {last}")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sub


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
