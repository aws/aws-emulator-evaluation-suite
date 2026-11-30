"""vvd-subnets-in-first-two-available-azs-round-trip."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-subnets-in-first-two-available-azs-round-trip"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The first two available zones each get a /24 that round-trips its reserved-IP count and defaults.

    AvailableIpAddressCount lands at 251, MapPublicIpOnLaunch/DefaultForAz default false, and a
    subnet with no explicit association rides the main table, invisible to the subnet-id filter.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-sub-")
    vpc = _vpc(ctx, ec2, tag)
    zones = _azs(ec2, 2)
    made = [_subnet(ctx, ec2, vpc, f"10.0.{i}.0/24", az, tag) for i, az in enumerate(zones, start=1)]
    ids = [s["SubnetId"] for s in made]

    got = sorted(ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"],
                 key=lambda s: s["CidrBlock"])
    assert [s["SubnetId"] for s in got] == ids, (
        f"the VPC lists subnets {[s['SubnetId'] for s in got]!r}, the trajectory made {ids!r}"
    )
    shape = [(s["CidrBlock"], s["AvailabilityZone"], s["AvailableIpAddressCount"],
              s["MapPublicIpOnLaunch"], s["DefaultForAz"], s["VpcId"]) for s in got]
    want = [(f"10.0.{i}.0/24", az, 251, False, False, vpc) for i, az in enumerate(zones, start=1)]
    assert shape == want, f"the subnets read {shape!r}, expected {want!r}"
    assert len({s["AvailabilityZone"] for s in got}) == 2, "the two subnets share a zone"

    explicit = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": ids}])["RouteTables"]
    assert explicit == [], (
        f"neither subnet was associated explicitly, yet route tables {explicit!r} claim them"
    )


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, *not_found: str) -> None:
    """One teardown call, retried while a dependency drains; a failed delete raises."""
    deadline = time.monotonic() + 200
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(5)


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(
        lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound")
    )
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
