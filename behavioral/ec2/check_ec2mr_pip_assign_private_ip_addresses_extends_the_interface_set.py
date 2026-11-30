"""ec2mr-pip-assign-private-ip-addresses-extends-the-interface-set."""

from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "ec2mr-pip-assign-private-ip-addresses-extends-the-interface-set"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AssignPrivateIpAddresses with one explicit and one counted address grows a one-address
    interface to three without moving its Primary, and re-assigning a held address changes nothing.
    """

    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")

    eni = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]], Description=f"{tag} grown interface",
        TagSpecifications=[{"ResourceType": "network-interface",
                           "Tags": [{"Key": "Name", "Value": tag}]}])["NetworkInterface"]
    nic = eni["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", nic))

    start = eni["PrivateIpAddresses"]
    assert len(start) == 1, (
        f"a network interface created with no secondary addresses holds exactly its primary; "
        f"{nic} came back with {[a['PrivateIpAddress'] for a in start]!r}"
    )
    primary = start[0]["PrivateIpAddress"]

    wanted = _free_host(est["cidr"], [primary])
    ec2.assign_private_ip_addresses(NetworkInterfaceId=nic, PrivateIpAddresses=[wanted])
    ec2.assign_private_ip_addresses(NetworkInterfaceId=nic, SecondaryPrivateIpAddressCount=1)

    read = _poll_until(
        lambda: ec2.describe_network_interfaces(
            NetworkInterfaceIds=[nic])["NetworkInterfaces"][0],
        lambda e: len(e["PrivateIpAddresses"]) == 3,
        timeout_s=60.0, description=f"{nic} holds 3 addresses after two Assign calls")
    addrs = read["PrivateIpAddresses"]
    assert len(addrs) == 3, (
        f"one explicit and one counted assignment on top of the primary makes 3 addresses; {nic} "
        f"holds {[a['PrivateIpAddress'] for a in addrs]!r}"
    )
    got = {a["PrivateIpAddress"] for a in addrs}
    assert wanted in got, (
        f"the explicitly requested address {wanted!r} is not in the interface's set {sorted(got)!r}"
    )
    assert read["PrivateIpAddress"] == primary, (
        f"assigning secondary addresses must not move the primary: it was {primary!r} and now reads "
        f"{read['PrivateIpAddress']!r}"
    )
    prims = [a["PrivateIpAddress"] for a in addrs if a["Primary"]]
    assert prims == [primary], (
        f"exactly one address stays flagged Primary and it is {primary!r}; got {prims!r}"
    )

    # Re-assigning an address the interface ALREADY holds is accepted and changes nothing;
    # an emulator that either rejects it or appends a duplicate is wrong.
    ec2.assign_private_ip_addresses(NetworkInterfaceId=nic, PrivateIpAddresses=[wanted])
    again = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[nic])["NetworkInterfaces"][0]["PrivateIpAddresses"]
    assert {a["PrivateIpAddress"] for a in again} == got, (
        f"re-assigning {wanted!r}, which {nic} already held, changed the set from {sorted(got)!r} "
        f"to {sorted(a['PrivateIpAddress'] for a in again)!r}"
    )
    assert len(again) == 3, (
        f"re-assigning a held address must not append a duplicate; {nic} now holds {len(again)} "
        f"entries: {[a['PrivateIpAddress'] for a in again]!r}"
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
    """Delete one network resource, retrying while a dependency drains; never raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    A final failure raises.
    """
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    last = None
    for _ in range(30):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            if "NotFound" in str(exc):
                return
            time.sleep(5)
    raise RuntimeError(f"could not delete {kind} {ident}: {last}")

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
