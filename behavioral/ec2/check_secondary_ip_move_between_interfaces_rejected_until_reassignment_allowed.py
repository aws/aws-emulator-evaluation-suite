"""secondary-ip-move-between-interfaces-rejected-until-reassignment-allowed."""

from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-ip-move-between-interfaces-rejected-until-reassignment-allowed"
GROUP = "private-ip-reassignment"
SERVICES = ["ec2"]

_VPC_CIDR = "10.83.0.0/16"
_SUBNET_CIDR = "10.83.7.0/28"
# A /28 holds 16 addresses; AWS reserves the first four and the last one of every subnet.
_SUBNET_USABLE = 11

_ENI_ID = re.compile(r"^eni-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone.

    A DependencyViolation waits for the holder to drain, with a bounded backoff, then raises.
    """

    def run_undo() -> None:
        delay = 1.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)

    return run_undo


def _poll(ctx, read, done, what: str, budget_s: float = 120.0):
    """Read until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + max(10.0, min(budget_s, (ctx.time_left() or 900.0) - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2.0)


def _addresses(ec2, eni: str) -> set[str]:
    found = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"]
    assert len(found) == 1, f"DescribeNetworkInterfaces for {eni} returned {len(found)} entries"
    return {a["PrivateIpAddress"] for a in found[0]["PrivateIpAddresses"]}


def _available(ec2, subnet: str) -> int:
    return ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]["AvailableIpAddressCount"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A secondary address held by one interface moves to another in the subnet only with
    AllowReassignment: without it the move is refused and both sets stay; with it the address
    leaves its holder. Assigning two secondary addresses lowers AvailableIpAddressCount by two.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssignPrivateIpAddresses.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipmove-")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                {"Key": "sim2real", "Value": CHECK}]}]

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available availability zone"

    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc), f"CreateVpc returned a VpcId of unexpected shape: {vpc!r}"

    created = ec2.create_subnet(VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                                TagSpecifications=spec("subnet"))["Subnet"]
    subnet = created["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet), f"CreateSubnet returned a SubnetId of unexpected shape: {subnet!r}"
    assert created["AvailableIpAddressCount"] == _SUBNET_USABLE, (
        f"a new {_SUBNET_CIDR} subnet reported {created['AvailableIpAddressCount']!r} available "
        f"addresses, expected {_SUBNET_USABLE}")

    holder_eni = ec2.create_network_interface(
        SubnetId=subnet, SecondaryPrivateIpAddressCount=1, Description=f"{label} holder",
        TagSpecifications=spec("network-interface"))["NetworkInterface"]
    holder = holder_eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=holder),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert _ENI_ID.match(holder), f"CreateNetworkInterface returned an id of unexpected shape: {holder!r}"

    taker_eni = ec2.create_network_interface(
        SubnetId=subnet, Description=f"{label} taker",
        TagSpecifications=spec("network-interface"))["NetworkInterface"]
    taker = taker_eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=taker),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert _ENI_ID.match(taker), f"CreateNetworkInterface returned an id of unexpected shape: {taker!r}"

    holder_primary = holder_eni["PrivateIpAddress"]
    secondaries = [a["PrivateIpAddress"] for a in holder_eni["PrivateIpAddresses"]
                   if not a["Primary"]]
    assert len(secondaries) == 1, (
        f"the holder was created with one secondary address; it lists {secondaries!r}")
    moved = secondaries[0]
    taker_primary = taker_eni["PrivateIpAddress"]
    assert len({holder_primary, moved, taker_primary}) == 3, (
        f"the three addresses must be distinct: {holder_primary!r}, {moved!r}, {taker_primary!r}")

    # Three addresses are now in use out of the usable eleven.
    before = _poll(ctx, lambda: _available(ec2, subnet), lambda n: n == _SUBNET_USABLE - 3,
                   f"AvailableIpAddressCount == {_SUBNET_USABLE - 3} after two interfaces")

    counted = ec2.assign_private_ip_addresses(NetworkInterfaceId=taker,
                                              SecondaryPrivateIpAddressCount=2)
    assert counted["NetworkInterfaceId"] == taker, (
        f"the count assignment answered for {counted['NetworkInterfaceId']!r}, not the taker")
    picked = {a["PrivateIpAddress"] for a in counted["AssignedPrivateIpAddresses"]}
    net = ipaddress.ip_network(_SUBNET_CIDR)
    assert len(picked) == 2 and all(ipaddress.ip_address(a) in net for a in picked), (
        f"SecondaryPrivateIpAddressCount=2 assigned {sorted(picked)!r}; expected two addresses in "
        f"{_SUBNET_CIDR}")
    assert not picked & {holder_primary, moved, taker_primary}, (
        f"the auto-assigned addresses {sorted(picked)!r} overlap an address already in use")
    after = _poll(ctx, lambda: _available(ec2, subnet), lambda n: n == before - 2,
                  f"AvailableIpAddressCount == {before - 2} after two secondary addresses")
    assert after == before - 2, f"AvailableIpAddressCount went from {before} to {after!r}"

    taker_set = _poll(ctx, lambda: _addresses(ec2, taker), lambda s: picked <= s,
                      "the taker lists both auto-assigned addresses")
    assert taker_set == {taker_primary} | picked, (
        f"the taker holds {sorted(taker_set)!r}, expected its primary and {sorted(picked)!r}")
    holder_set = _addresses(ec2, holder)
    assert holder_set == {holder_primary, moved}, (
        f"the holder holds {sorted(holder_set)!r}, expected {sorted({holder_primary, moved})!r}")

    got = _refusal(lambda: ec2.assign_private_ip_addresses(
        NetworkInterfaceId=taker, PrivateIpAddresses=[moved]))
    want = ("InvalidParameterValue", f"[{moved}] assigned, but move is not allowed.")
    assert got == want, f"moving a held secondary address without the flag answered {got!r}, expected {want!r}"
    assert _addresses(ec2, taker) == taker_set, "the refused move changed the taker's addresses"
    assert _addresses(ec2, holder) == holder_set, "the refused move changed the holder's addresses"

    granted = ec2.assign_private_ip_addresses(
        NetworkInterfaceId=taker, PrivateIpAddresses=[moved], AllowReassignment=True)
    assert granted["NetworkInterfaceId"] == taker, (
        f"the reassignment answered for {granted['NetworkInterfaceId']!r}, not the taker")
    listed = [a["PrivateIpAddress"] for a in granted["AssignedPrivateIpAddresses"]]
    assert listed == [moved], (
        f"AssignedPrivateIpAddresses listed {listed!r}, expected exactly the moved address")

    taker_final = _poll(ctx, lambda: _addresses(ec2, taker), lambda s: moved in s,
                        "the taker lists the reassigned address")
    assert taker_final == taker_set | {moved}, (
        f"the taker holds {sorted(taker_final)!r}, expected {sorted(taker_set | {moved})!r}")
    holder_final = _poll(ctx, lambda: _addresses(ec2, holder), lambda s: moved not in s,
                         "the holder no longer lists the reassigned address")
    assert holder_final == {holder_primary}, (
        f"the holder holds {sorted(holder_final)!r}, expected only its primary {holder_primary!r}")
    # A move keeps the address in use, so the subnet's free count does not change.
    settled = _poll(ctx, lambda: _available(ec2, subnet), lambda n: n == after,
                    f"AvailableIpAddressCount stays {after} after the move")
    assert settled == after, f"AvailableIpAddressCount moved from {after} to {settled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
