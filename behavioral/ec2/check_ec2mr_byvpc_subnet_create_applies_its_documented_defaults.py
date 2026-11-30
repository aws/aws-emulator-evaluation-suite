"""ec2mr-byvpc-subnet-create-applies-its-documented-defaults."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-subnet-create-applies-its-documented-defaults"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A created subnet applies its documented defaults explicitly, not by omission, and the
    account's default-for-az subnets carry the opposite settings on the same flags.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    est = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    ec2 = ctx.client("ec2")
    sub = est["subnet_obj"]

    expected = {"MapPublicIpOnLaunch": False, "DefaultForAz": False, "EnableDns64": False,
                "Ipv6Native": False, "AssignIpv6AddressOnCreation": False,
                "MapCustomerOwnedIpOnLaunch": False}
    for key, want in expected.items():
        assert key in sub, (
            f"CreateSubnet must report {key!r} explicitly rather than omitting it — an absent flag "
            f"is not a default. The response carried {sorted(sub)!r}"
        )
        assert sub[key] is want, (
            f"{key} defaults to {want!r} on a subnet created without it; {sub['SubnetId']} reports "
            f"{sub[key]!r}"
        )
    assert sub["AvailableIpAddressCount"] == 11, (
        f"a /28 has 16 addresses and AWS reserves 5, so a fresh subnet reports 11 available; "
        f"{sub['SubnetId']} reports {sub['AvailableIpAddressCount']!r}"
    )
    assert sub["AvailabilityZone"] == est["az"], (
        f"the subnet must land in the requested AZ {est['az']!r}; it reports "
        f"{sub['AvailabilityZone']!r}"
    )
    assert sub["VpcId"] == est["vpc"], (
        f"the subnet must belong to {est['vpc']!r}; it reports {sub['VpcId']!r}"
    )
    read = ec2.describe_subnets(SubnetIds=[sub["SubnetId"]])["Subnets"][0]
    for key, want in expected.items():
        assert read.get(key) is want, (
            f"DescribeSubnets must agree with CreateSubnet on {key}: created {want!r}, read "
            f"{read.get(key)!r}"
        )

    # The differential: the account baseline's default-for-az subnets carry the OPPOSITE settings,
    # so an emulator that hardcodes either answer fails one half. Graded by membership and shape:
    # every subnet the filter lists, never how many the account holds.
    dsubs = ec2.describe_subnets(
        Filters=[{"Name": "default-for-az", "Values": ["true"]}])["Subnets"]
    assert len(dsubs) >= 1, (
        f"the account baseline holds a default-for-az subnet in {ctx.region!r}; the filter "
        f"returned none"
    )
    assert sub["SubnetId"] not in {s["SubnetId"] for s in dsubs}, (
        f"the created subnet {sub['SubnetId']!r} is listed under default-for-az=true"
    )
    assert all(s["DefaultForAz"] is True for s in dsubs), (
        f"every subnet matching default-for-az=true must report DefaultForAz true; got "
        f"{[(s['SubnetId'], s['DefaultForAz']) for s in dsubs]!r}"
    )
    assert all(s["MapPublicIpOnLaunch"] is True for s in dsubs), (
        f"a default subnet auto-assigns public IPv4, unlike the one created above; got "
        f"{[(s['SubnetId'], s['MapPublicIpOnLaunch']) for s in dsubs]!r}"
    )
    assert len({s["VpcId"] for s in dsubs}) == 1, (
        f"every default-for-az subnet lives in the region's one default VPC; they report VPCs "
        f"{sorted({s['VpcId'] for s in dsubs})!r}"
    )


def _usable_azs(ec2, want: str = "t3.micro") -> list[str]:
    """The available AZs that actually offer `want`.

    Both reads are needed: describe_instance_type_offerings never reports zone state, and
    describe_availability_zones says nothing about instance types. AZ names are per-account aliases
    for different physical zones, and not every zone offers every instance type.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in region {ec2.meta.region_name!r} offers {want!r}; this region cannot "
        f"run the check"
    )
    return usable

def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains; a real failure raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    deadline = time.monotonic() + 150.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(5)

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str, *, region: str | None = None) -> dict:
    """A VPC, one subnet in a DERIVED availability zone, and one security group.

    Each cleanup is registered immediately after the create it undoes, so LIFO tears the estate down
    in reverse dependency order (security group, then subnet, then VPC) even if an assertion below
    fails.
    """
    ec2 = ctx.client("ec2", region=region)
    tspec = [{"Key": "Name", "Value": tag}, {"Key": "sim2real", "Value": "ec2-multiregion"}]
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tspec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))
    az = _usable_azs(ec2)[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=sub_cidr, AvailabilityZone=az,
                               TagSpecifications=[{"ResourceType": "subnet",
                                                   "Tags": tspec}])["Subnet"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet["SubnetId"]))
    sg = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-ec2mr-sg-"),
                                   Description=f"{tag} security group", VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "sg", sg))
    return {"ec2": ec2, "vpc": vpc, "subnet": subnet["SubnetId"], "subnet_obj": subnet,
            "sg": sg, "az": az, "cidr": sub_cidr}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
