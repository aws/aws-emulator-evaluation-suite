"""ec2mr-byvpc-deleting-a-subnet-that-still-holds-an-interface-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-deleting-a-subnet-that-still-holds-an-interface-rejected"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet holding a network interface refuses deletion; removing the interface releases it.

    An interface, not an instance, is what pins a subnet, so both the subnet and the interface must
    survive the refusal intact, and the identical delete must succeed once the interface is gone.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    est = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    ec2 = ctx.client("ec2")
    eni = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]],
        Description=f"{tag} subnet pin")["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", eni))

    got = _error_code(lambda: ec2.delete_subnet(SubnetId=est["subnet"]))
    assert got == (
        "DependencyViolation",
        f"The subnet '{est['subnet']}' has dependencies and cannot be deleted.",
    ), (
        f"deleting subnet {est['subnet']} while interface {eni} lives in it must fail "
        f"DependencyViolation with the dependency message; got {got!r}"
    )
    subs = ec2.describe_subnets(SubnetIds=[est["subnet"]])["Subnets"]
    assert [s["SubnetId"] for s in subs] == [est["subnet"]], (
        f"the refused delete must leave the subnet describable; got "
        f"{[s['SubnetId'] for s in subs]!r}"
    )
    enis = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"]
    assert [e["NetworkInterfaceId"] for e in enis] == [eni], (
        f"the refused delete must leave the interface intact; got "
        f"{[e['NetworkInterfaceId'] for e in enis]!r}"
    )
    assert enis[0]["SubnetId"] == est["subnet"], (
        f"the interface must still name {est['subnet']!r} as its subnet; it names "
        f"{enis[0]['SubnetId']!r}"
    )

    # Positive control: remove the one dependency and the same delete succeeds.
    ec2.delete_network_interface(NetworkInterfaceId=eni)
    _poll_until(lambda: _code_or_succeeded(lambda: ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni])),
        lambda c: c[0] == "InvalidNetworkInterfaceID.NotFound", timeout_s=120.0,
        description=f"interface {eni} stops resolving after deletion")
    ec2.delete_subnet(SubnetId=est["subnet"])
    gone = _poll_until(lambda: _code_or_succeeded(lambda: ec2.describe_subnets(
        SubnetIds=[est["subnet"]])),
        lambda c: c[0] == "InvalidSubnetID.NotFound", timeout_s=120.0,
        description=f"subnet {est['subnet']} stops resolving once the interface is gone")
    assert gone == (
        "InvalidSubnetID.NotFound", f"The subnet ID '{est['subnet']}' does not exist"
    ), (
        f"with the interface removed the subnet delete must succeed and the id must stop resolving "
        f"with InvalidSubnetID.NotFound; got {gone!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _error_code(fn) -> tuple[str, str]:
    """The (AWS error code, message) fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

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
    """Delete one network resource, retrying while a dependency drains; a failed delete raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    not_found = {"vpc": "InvalidVpcID.NotFound", "subnet": "InvalidSubnetID.NotFound",
                 "sg": "InvalidGroup.NotFound", "eni": "InvalidNetworkInterfaceID.NotFound"}[kind]
    deadline = time.monotonic() + 150.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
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

def _code_or_succeeded(fn) -> tuple[str, str]:
    """The (error code, message) fn() raises, or ("<succeeded>", "") when it succeeds.

    Deliberately NOT _error_code: this one is for POLLING a deletion to converge, where a call that
    still succeeds is a legitimate not-yet rather than the fidelity signal _error_code raises on.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "<succeeded>", ""


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
