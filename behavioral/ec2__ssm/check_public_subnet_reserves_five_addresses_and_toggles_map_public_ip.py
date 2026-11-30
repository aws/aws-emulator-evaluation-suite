"""public-subnet-reserves-five-addresses-and-toggles-map-public-ip."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "public-subnet-reserves-five-addresses-and-toggles-map-public-ip"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A /24 subnet reports 251 usable addresses because the VPC reserves five, MapPublicIpOnLaunch
    starts false and flips only through ModifySubnetAttribute, and the server-side
    map-public-ip-on-launch filter matches only the subnet that was actually flipped.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=vpc))

    az = _usable_az(ec2, "t3.micro")
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Subnet"]
    sid = subnet["SubnetId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_subnet(SubnetId=sid))

    assert subnet["AvailableIpAddressCount"] == 251, (
        f"a /24 holds 256 addresses and VPC reserves five of them, so a fresh subnet reports 251 "
        f"available; got {subnet['AvailableIpAddressCount']!r}"
    )
    assert subnet["MapPublicIpOnLaunch"] is False, (
        f"MapPublicIpOnLaunch was omitted at create, and EC2's default for a subnet in a "
        f"non-default VPC is FALSE; got {subnet['MapPublicIpOnLaunch']!r}"
    )
    assert subnet["AvailabilityZone"] == az, (
        f"the declared AZ must survive; asked for {az!r}, got {subnet['AvailabilityZone']!r}"
    )
    assert subnet["CidrBlock"] == "10.0.1.0/24", (
        f"the declared CIDR must survive; got {subnet['CidrBlock']!r}"
    )
    assert subnet["State"] == "available", (
        f"a subnet is 'available' as soon as CreateSubnet returns; got {subnet['State']!r}"
    )

    ec2.modify_subnet_attribute(SubnetId=sid, MapPublicIpOnLaunch={"Value": True})
    after = _describe_subnet(ec2, sid)
    assert after["MapPublicIpOnLaunch"] is True, (
        f"ModifySubnetAttribute must be observable through DescribeSubnets; got "
        f"{after['MapPublicIpOnLaunch']!r}"
    )
    assert after["AvailableIpAddressCount"] == 251, (
        f"flipping the launch flag allocates no addresses, so the count is unchanged at 251; got "
        f"{after['AvailableIpAddressCount']!r}"
    )

    # The server-side filter over the flag is a second, independent code path.
    matched = []
    for page in ec2.get_paginator("describe_subnets").paginate(Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "map-public-ip-on-launch", "Values": ["true"]}]):
        matched.extend(s["SubnetId"] for s in page["Subnets"])
    assert matched == [sid], (
        f"the map-public-ip-on-launch=true filter must select exactly the modified subnet; got "
        f"{matched!r}"
    )


def _usable_az(ec2, instance_type: str) -> str:
    """An AZ that is both available AND offers the instance type this estate launches.

    Both halves matter: describe_instance_type_offerings says nothing about zone state, and
    describe_availability_zones says nothing about instance types. An AZ name is a per-account alias,
    so a literal would be a different physical zone in the next account.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _describe_subnet(ec2, subnet_id: str) -> dict:
    subnets = []
    for page in ec2.get_paginator("describe_subnets").paginate(SubnetIds=[subnet_id]):
        subnets.extend(page["Subnets"])
    assert len(subnets) == 1, f"describe_subnets returned {len(subnets)} rows for {subnet_id!r}"
    return subnets[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
