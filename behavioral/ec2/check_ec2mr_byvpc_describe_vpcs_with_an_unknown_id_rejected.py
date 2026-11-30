"""ec2mr-byvpc-describe-vpcs-with-an-unknown-id-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-describe-vpcs-with-an-unknown-id-rejected"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeVpcs, DescribeSubnets and DescribeNetworkInterfaces each refuse an unknown id with
    their own NotFound code and exact message, while the same id used as a Filter value returns an
    empty list rather than raising.
    """

    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    est = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")

    vpc_id, subnet_id, eni_id = (
        "vpc-0123456789abcdef0", "subnet-0123456789abcdef0", "eni-0123456789abcdef0")

    vpc_code, vpc_message = _error(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]))
    assert vpc_code == "InvalidVpcID.NotFound", (
        f"DescribeVpcs with an unknown id must fail InvalidVpcID.NotFound; got {vpc_code!r}"
    )
    expected = f"The vpc ID '{vpc_id}' does not exist"
    assert vpc_message == expected, f"expected message {expected!r}, got {vpc_message!r}"

    sub_code, sub_message = _error(lambda: ec2.describe_subnets(SubnetIds=[subnet_id]))
    assert sub_code == "InvalidSubnetID.NotFound", (
        f"DescribeSubnets with an unknown id must fail InvalidSubnetID.NotFound; got {sub_code!r}"
    )
    expected = f"The subnet ID '{subnet_id}' does not exist"
    assert sub_message == expected, f"expected message {expected!r}, got {sub_message!r}"

    eni_code, eni_message = _error(lambda: ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni_id]))
    assert eni_code == "InvalidNetworkInterfaceID.NotFound", (
        f"DescribeNetworkInterfaces with an unknown id must fail "
        f"InvalidNetworkInterfaceID.NotFound; got {eni_code!r}"
    )
    expected = f"The networkInterface ID '{eni_id}' does not exist"
    assert eni_message == expected, f"expected message {expected!r}, got {eni_message!r}"

    # Effect absent, and the boundary: the SAME unknown ids used as FILTERS return empty lists and
    # raise nothing. An emulator that raises there breaks every grouping walk that filters.
    assert ec2.describe_vpcs(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]}])["Vpcs"] == [], (
        "an unknown vpc-id as a FILTER must return an empty list rather than raise"
    )
    assert ec2.describe_subnets(Filters=[
        {"Name": "subnet-id", "Values": [subnet_id]}])["Subnets"] == [], (
        "an unknown subnet-id as a FILTER must return an empty list rather than raise"
    )

    # Positive control in the same file: the real ids resolve.
    got = ec2.describe_vpcs(VpcIds=[est["vpc"]])["Vpcs"]
    assert [v["VpcId"] for v in got] == [est["vpc"]], (
        f"DescribeVpcs must resolve the real id {est['vpc']!r}; it returned "
        f"{[v['VpcId'] for v in got]!r}"
    )
    subs = ec2.describe_subnets(SubnetIds=[est["subnet"]])["Subnets"]
    assert [s["SubnetId"] for s in subs] == [est["subnet"]], (
        f"DescribeSubnets must resolve the real id {est['subnet']!r}; it returned "
        f"{[s['SubnetId'] for s in subs]!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) AWS returns when fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

def _usable_azs(ec2, want: str = "t3.micro") -> list[str]:
    """The available AZs that actually offer `want`.

    Both halves are load-bearing: describe_instance_type_offerings never reports zone state, and
    describe_availability_zones says nothing about instance types. A literal AZ name is the same
    capacity gamble wearing a fixed name, because AZ names are per-account aliases for different
    physical zones. Measured: an undirected create_subnet landed in us-east-1e, which does not offer
    t3.micro, and the follow-up RunInstances failed Unsupported.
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
    """Delete one network resource, retrying while a dependency drains; a failed delete raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    last = None
    for _ in range(30):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code != "DependencyViolation":
                raise
            last = exc
            time.sleep(5)
    raise AssertionError(f"could not delete {kind} {ident} after retries: {last}")

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str, *, region: str | None = None) -> dict:
    """A VPC, one subnet in a DERIVED availability zone, and one security group.

    Each cleanup is registered immediately after the create it undoes, so LIFO tears the estate down
    in reverse dependency order (security group, then subnet, then VPC) even if an assertion below
    fails.
    """
    ec2 = ctx.client("ec2", region=region) if region else ctx.client("ec2")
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
