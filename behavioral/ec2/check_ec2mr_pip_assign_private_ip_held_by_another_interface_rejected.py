"""ec2mr-pip-assign-private-ip-held-by-another-interface-rejected."""

from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "ec2mr-pip-assign-private-ip-held-by-another-interface-rejected"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An address already held by another interface cannot be moved: the move is rejected and
    neither interface's address set changes. Re-assigning an address an interface already holds,
    by contrast, is accepted as a no-op, so the rejection is about ownership, not availability.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")
    ec2 = ctx.client("ec2")
    first = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]],
        Description=f"{tag} owner")["NetworkInterface"]
    owner = first["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", owner))
    second = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]], SecondaryPrivateIpAddressCount=1,
        Description=f"{tag} taker")["NetworkInterface"]
    taker = second["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", taker))

    owned = first["PrivateIpAddress"]
    taker_before = {a["PrivateIpAddress"] for a in second["PrivateIpAddresses"]}
    assert len(taker_before) == 2, (
        f"the second interface was created with one secondary address, so it holds 2; it holds "
        f"{sorted(taker_before)!r}"
    )
    assert owned not in taker_before, (
        f"the two interfaces must start with disjoint addresses; {owned!r} is already in "
        f"{sorted(taker_before)!r}"
    )

    err = _error(lambda: ec2.assign_private_ip_addresses(
        NetworkInterfaceId=taker, PrivateIpAddresses=[owned]))
    want = ("InvalidParameterValue", f"[{owned}] assigned, but move is not allowed.")
    assert err == want, (
        f"moving {owned!r} from {owner} to {taker} answered {err!r}, expected {want!r}"
    )

    taker_after = {a["PrivateIpAddress"] for a in ec2.describe_network_interfaces(
        NetworkInterfaceIds=[taker])["NetworkInterfaces"][0]["PrivateIpAddresses"]}
    assert taker_after == taker_before, (
        f"the refused move must leave {taker} untouched: it held {sorted(taker_before)!r} and now "
        f"holds {sorted(taker_after)!r}"
    )
    owner_after = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[owner])["NetworkInterfaces"][0]
    assert owner_after["PrivateIpAddress"] == owned, (
        f"the refused move must leave {owner} holding {owned!r}; it now reports "
        f"{owner_after['PrivateIpAddress']!r}"
    )

    # Two positive controls in the same file. Re-assigning an address the interface ALREADY holds is
    # accepted — so the rejection is about ownership, not about the address being taken.
    held = sorted(taker_before - {second["PrivateIpAddress"]})[0]
    ec2.assign_private_ip_addresses(NetworkInterfaceId=taker, PrivateIpAddresses=[held])
    same = {a["PrivateIpAddress"] for a in ec2.describe_network_interfaces(
        NetworkInterfaceIds=[taker])["NetworkInterfaces"][0]["PrivateIpAddresses"]}
    assert same == taker_before, (
        f"re-assigning {held!r}, which {taker} already holds, must be a no-op; the set went from "
        f"{sorted(taker_before)!r} to {sorted(same)!r}"
    )
    fresh = _free_host(est["cidr"], taker_before | {owned})
    ec2.assign_private_ip_addresses(NetworkInterfaceId=taker, PrivateIpAddresses=[fresh])
    grown = _poll_until(
        lambda: {a["PrivateIpAddress"] for a in ec2.describe_network_interfaces(
            NetworkInterfaceIds=[taker])["NetworkInterfaces"][0]["PrivateIpAddresses"]},
        lambda s: fresh in s, timeout_s=60.0,
        description=f"the unowned address {fresh} lands on {taker}")
    expected = taker_before | {fresh}
    assert grown == expected, (
        f"an unowned in-CIDR address must be accepted, taking {taker} to {sorted(expected)!r}; it "
        f"reads {sorted(grown)!r}"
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
    """(code, message) of the error fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")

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
    """Delete one network resource, retrying while a dependency drains; a final failure raises.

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
