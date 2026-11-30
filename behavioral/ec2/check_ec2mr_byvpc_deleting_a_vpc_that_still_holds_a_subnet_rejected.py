"""ec2mr-byvpc-deleting-a-vpc-that-still-holds-a-subnet-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-deleting-a-vpc-that-still-holds-a-subnet-rejected"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC refuses deletion while any of its subnets survive, not just its first.

    Containment is set membership, not a single flag: removing one of two subnets must still
    leave the VPC blocked, and only emptying it fully lets the delete through.
    """

    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))
    az = _usable_azs(ec2)[0]
    subnet_a = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.1.0/28", AvailabilityZone=az,
                                 TagSpecifications=[{"ResourceType": "subnet", "Tags": [
                                     {"Key": "Name", "Value": tag}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet_a))
    subnet_b = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.2.0/28", AvailabilityZone=az,
                                 TagSpecifications=[{"ResourceType": "subnet", "Tags": [
                                     {"Key": "Name", "Value": tag}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet_b))

    expect_blocked = ("DependencyViolation",
                       f"The vpc '{vpc}' has dependencies and cannot be deleted.")
    got = _error_code(lambda: ec2.delete_vpc(VpcId=vpc))
    assert got == expect_blocked, (
        f"deleting {vpc} while it holds subnets {subnet_a} and {subnet_b} must fail "
        f"DependencyViolation with the dependency message; got {got!r}"
    )
    survived = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert [v["VpcId"] for v in survived] == [vpc], (
        f"the refused delete must leave {vpc} describable; DescribeVpcs returned "
        f"{[v['VpcId'] for v in survived]!r}"
    )

    # Emptying ONE of two subnets must not satisfy the dependency: subnet_b still pins the VPC.
    ec2.delete_subnet(SubnetId=subnet_a)
    _poll_until(lambda: _code_or_succeeded(lambda: ec2.describe_subnets(SubnetIds=[subnet_a])),
                lambda c: c[0] == "InvalidSubnetID.NotFound", timeout_s=120.0,
                description=f"subnet {subnet_a} stops resolving after deletion")
    got = _error_code(lambda: ec2.delete_vpc(VpcId=vpc))
    assert got == expect_blocked, (
        f"{vpc} must still refuse deletion after only {subnet_a} is gone, because {subnet_b} "
        f"remains; got {got!r}"
    )
    survived = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert [v["VpcId"] for v in survived] == [vpc], (
        f"the still-refused delete must leave {vpc} describable; DescribeVpcs returned "
        f"{[v['VpcId'] for v in survived]!r}"
    )

    # Positive control: emptying the second subnet too finally lets the delete through.
    ec2.delete_subnet(SubnetId=subnet_b)
    _poll_until(lambda: _code_or_succeeded(lambda: ec2.describe_subnets(SubnetIds=[subnet_b])),
                lambda c: c[0] == "InvalidSubnetID.NotFound", timeout_s=120.0,
                description=f"subnet {subnet_b} stops resolving after deletion")
    ec2.delete_vpc(VpcId=vpc)
    gone = _poll_until(lambda: _code_or_succeeded(lambda: ec2.describe_vpcs(VpcIds=[vpc])),
                       lambda c: c[0] == "InvalidVpcID.NotFound", timeout_s=120.0,
                       description=f"{vpc} stops resolving after both subnets were removed")
    assert gone == ("InvalidVpcID.NotFound", f"The vpc ID '{vpc}' does not exist"), (
        f"after both subnets are gone the VPC delete must succeed and the id must stop resolving "
        f"with InvalidVpcID.NotFound; got {gone!r}"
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
