"""ec2mr-pip-eni-secondary-ip-set-round-trips."""

from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "ec2mr-pip-eni-secondary-ip-set-round-trips"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ENI holding three private IPs round-trips all three, exactly one flagged Primary.

    The address set requested at create time is the set it HOLDS on an independent read, within the
    subnet's CIDR, and the subnet's free-address counter moves by the same three.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-ec2mr-pip-")

    vpc_cidr, sub_cidr = "10.61.0.0/16", "10.61.1.0/28"
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))

    az = _usable_azs(ec2, "t3.micro")[0]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=sub_cidr, AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet",
                            "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet["SubnetId"]))

    free_before = subnet["AvailableIpAddressCount"]
    assert free_before == 11, (
        f"a /28 subnet has 16 addresses of which AWS reserves 5, so AvailableIpAddressCount should "
        f"be 11 on creation; got {free_before!r}"
    )

    created = ec2.create_network_interface(
        SubnetId=subnet["SubnetId"], Description=f"{tag} three-address interface",
        SecondaryPrivateIpAddressCount=2,
        TagSpecifications=[{"ResourceType": "network-interface",
                            "Tags": [{"Key": "Name", "Value": tag}]}])["NetworkInterface"]
    eni = created["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", eni))

    # Cardinality FIRST, on the create response: iterating an address list that came back with one
    # entry would assert nothing at all.
    made = created["PrivateIpAddresses"]
    assert len(made) == 3, (
        f"asked for 1 primary + 2 secondary addresses; CreateNetworkInterface returned "
        f"{len(made)}: {[a['PrivateIpAddress'] for a in made]!r}"
    )

    read = _poll_until(
        lambda: ec2.describe_network_interfaces(
            NetworkInterfaceIds=[eni])["NetworkInterfaces"][0],
        lambda e: len(e["PrivateIpAddresses"]) == 3,
        timeout_s=60.0, description=f"interface {eni} reads back 3 private addresses",
    )
    addrs = read["PrivateIpAddresses"]
    assert len(addrs) == 3, (
        f"DescribeNetworkInterfaces reports {len(addrs)} addresses for {eni}, expected the 3 that "
        f"CreateNetworkInterface returned: {[a['PrivateIpAddress'] for a in addrs]!r}"
    )
    assert {a["PrivateIpAddress"] for a in addrs} == {a["PrivateIpAddress"] for a in made}, (
        f"the address SET changed between create and describe: created "
        f"{sorted(a['PrivateIpAddress'] for a in made)!r}, read back "
        f"{sorted(a['PrivateIpAddress'] for a in addrs)!r}"
    )

    primaries = [a["PrivateIpAddress"] for a in addrs if a["Primary"]]
    assert len(primaries) == 1, (
        f"exactly one address on an interface is the primary; {eni} reports {len(primaries)} "
        f"flagged Primary: {primaries!r} out of {[a['PrivateIpAddress'] for a in addrs]!r}"
    )
    assert primaries[0] == read["PrivateIpAddress"], (
        f"the interface's scalar PrivateIpAddress is {read['PrivateIpAddress']!r} but the address "
        f"flagged Primary in PrivateIpAddresses is {primaries[0]!r} — the two views disagree"
    )

    net = ipaddress.ip_network(sub_cidr)
    outside = [a["PrivateIpAddress"] for a in addrs
               if ipaddress.ip_address(a["PrivateIpAddress"]) not in net]
    assert outside == [], (
        f"every private address must be allocated out of the subnet's CIDR {sub_cidr}; "
        f"{outside!r} fall outside it"
    )

    # An omission stays an omission: this VPC has DNS hostnames disabled (the create-time default),
    # so the PRIMARY address entry carries no PrivateDnsName key at all while each secondary
    # carries it as the empty string. Measured twice against real AWS in this account. An emulator
    # that helpfully materialises the key on the primary, or drops it from the secondaries, has
    # changed what a caller reading it sees.
    prim_entry = [a for a in addrs if a["Primary"]][0]
    assert "PrivateDnsName" not in prim_entry, (
        f"the primary address entry should carry no PrivateDnsName in a VPC with DNS hostnames "
        f"disabled; got {prim_entry!r}"
    )
    secondaries = [a for a in addrs if not a["Primary"]]
    assert [a.get("PrivateDnsName") for a in secondaries] == ["", ""], (
        f"each secondary address entry should carry PrivateDnsName as the empty string; got "
        f"{[a.get('PrivateDnsName') for a in secondaries]!r}"
    )

    free_after = _poll_until(
        lambda: ec2.describe_subnets(SubnetIds=[subnet["SubnetId"]])
        ["Subnets"][0]["AvailableIpAddressCount"],
        lambda n: n == free_before - 3,
        timeout_s=60.0,
        description=f"subnet free-address count falls from {free_before} to {free_before - 3}",
    )
    assert free_after == free_before - 3, (
        f"three addresses were allocated, so AvailableIpAddressCount should have fallen from "
        f"{free_before} to {free_before - 3}; it reads {free_after}"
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

    Both halves are load-bearing: describe_instance_type_offerings never reports zone state, and
    describe_availability_zones says nothing about instance types. A literal AZ name is the same
    capacity gamble wearing a fixed name, because AZ names are per-account aliases.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ in {ec2.meta.region_name} offers {want!r}"
    return usable


def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains; a final failure raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    A final failure raises, so the runner records it in cleanup_detail.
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
