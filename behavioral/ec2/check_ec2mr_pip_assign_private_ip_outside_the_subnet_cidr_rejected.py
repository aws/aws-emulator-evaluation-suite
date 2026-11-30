"""ec2mr-pip-assign-private-ip-outside-the-subnet-cidr-rejected."""

from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "ec2mr-pip-assign-private-ip-outside-the-subnet-cidr-rejected"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An address outside the subnet's CIDR is refused, the interface's IP set is unchanged
    afterward, and a legal address on the same interface still succeeds — an emulator that stores
    whatever address it is handed would report an IP that could never have been allocated.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")
    ec2 = ctx.client("ec2")
    eni = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]],
        Description=f"{tag} cidr boundary")["NetworkInterface"]
    nic = eni["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", nic))
    before = {a["PrivateIpAddress"] for a in eni["PrivateIpAddresses"]}
    assert len(before) == 1, f"the fresh interface should hold one address; it holds {before!r}"

    outside = "10.99.99.99"
    assert ipaddress.ip_address(outside) not in ipaddress.ip_network(est["cidr"]), (
        f"the test address {outside!r} must lie outside the subnet CIDR {est['cidr']}"
    )
    code, message = _error(lambda: ec2.assign_private_ip_addresses(
        NetworkInterfaceId=nic, PrivateIpAddresses=[outside]))
    assert code == "InvalidParameterValue", (
        f"assigning {outside!r}, outside {est['cidr']}, must fail InvalidParameterValue; real AWS "
        f"says \"Address does not fall within the subnet's address range\". Got {code!r}"
    )
    assert message == "Address does not fall within the subnet's address range", (
        f"assigning {outside!r}, outside {est['cidr']}, must fail with the exact message real AWS "
        f"returns. Got {message!r}"
    )

    after = {a["PrivateIpAddress"] for a in ec2.describe_network_interfaces(
        NetworkInterfaceIds=[nic])["NetworkInterfaces"][0]["PrivateIpAddresses"]}
    assert after == before, (
        f"the refused address must leave no trace: the interface held {sorted(before)!r} and now "
        f"holds {sorted(after)!r}"
    )
    assert outside not in after, f"the refused address {outside!r} is on the interface: {after!r}"

    # Positive control in the same file: a legal address on the same interface succeeds, so the
    # rejection above is about the CIDR and not about AssignPrivateIpAddresses being broken here.
    legal = _free_host(est["cidr"], before)
    ec2.assign_private_ip_addresses(NetworkInterfaceId=nic, PrivateIpAddresses=[legal])
    control = _poll_until(
        lambda: {a["PrivateIpAddress"] for a in ec2.describe_network_interfaces(
            NetworkInterfaceIds=[nic])["NetworkInterfaces"][0]["PrivateIpAddresses"]},
        lambda s: legal in s, timeout_s=60.0,
        description=f"the in-CIDR address {legal} lands on {nic}")
    expected = before | {legal}
    assert control == expected, (
        f"the control assignment should extend the set to {sorted(expected)!r}; it reads "
        f"{sorted(control)!r}"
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

def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises.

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
    """Delete one network resource, retrying while a dependency drains.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    not_found = {"vpc": "InvalidVpcID.NotFound", "subnet": "InvalidSubnetID.NotFound",
                 "sg": "InvalidGroup.NotFound",
                 "eni": "InvalidNetworkInterfaceID.NotFound"}[kind]
    deadline = time.monotonic() + 150.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code == "DependencyViolation" and time.monotonic() < deadline:
                time.sleep(5)
                continue
            raise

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

def _free_host(cidr: str, taken) -> str:
    """A host address inside `cidr` that is not in `taken`.

    Never an index into the network: a private address is allocated at random inside the
    subnet, so a literal `ip_network(cidr)[9]` can BE the address the service already handed out — and
    then assigning it is an accepted no-op, the set never grows, and the check times out asserting a
    cardinality that could never be reached. AWS reserves the first four and the last address of every
    subnet, so the usable window starts at index 4.
    """
    import ipaddress

    net = ipaddress.ip_network(cidr)
    used = {str(t) for t in taken}
    for host in list(net.hosts())[3:]:
        if str(host) not in used:
            return str(host)
    raise AssertionError(
        f"no free host address left in {cidr} outside {sorted(used)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
