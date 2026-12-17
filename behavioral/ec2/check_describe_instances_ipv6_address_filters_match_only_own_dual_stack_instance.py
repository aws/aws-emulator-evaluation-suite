"""describe-instances-ipv6-address-filters-match-only-own-dual-stack-instance."""

from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-ipv6-address-filters-match-only-own-dual-stack-instance"
GROUP = "instance-filters"
SERVICES = ["ec2"]

_DOC_ADDRESS = "2001:db8::1"
_ADDRESS_FILTERS = ("ipv6-address", "network-interface.ipv6-addresses.ipv6-address")
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"


def _budget_s(ctx, floor_s: float = 60.0, reserve_s: float = 20.0) -> float:
    """Seconds a wait may take: what the runner still allows, never below the floor."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _poll(ctx, what: str, probe):
    """Return probe()'s first truthy answer; raise naming ``what`` once the budget is spent."""
    budget = _budget_s(ctx)
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not observed within {budget:.0f}s")
        time.sleep(2)


def _delete_when_free(ctx, delete, gone_code: str) -> None:
    """Delete a network resource, waiting out DependencyViolation while its users drain."""
    deadline = time.monotonic() + _budget_s(ctx, floor_s=30.0, reserve_s=5.0)
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"still in use after 10 delete attempts ({gone_code} expected at the end)")


def _terminate(ctx, ec2, iid: str) -> None:
    """Terminate the instance and wait until it reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[iid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    budget = _budget_s(ctx, floor_s=60.0, reserve_s=60.0)
    deadline = time.monotonic() + budget
    while True:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} {budget:.0f}s after TerminateInstances")
        time.sleep(2)


def _instances_matching(ec2, name: str, value: str) -> list[str]:
    """Every instance id one DescribeInstances filter selects, across all pages."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": name, "Values": [value]}]
    )
    return sorted(i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"])


def _zone_offering(ec2, instance_type: str) -> str:
    """An available zone of the Region that offers ``instance_type``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type!r}; offerings {sorted(offered)!r}"
    return zones[0]


def _shaped(value: str, prefix: str) -> str:
    """``value`` when it has the documented ``<prefix>-<17 hex>`` id form; raise otherwise."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{17}}", value), f"{prefix} id has the form {value!r}"
    return value


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                             {"Key": "sim2real", "Value": name}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Both IPv6 address filters of DescribeInstances select exactly the instance holding that
    address in a dual-stack subnet, and select nothing for a documentation or unassigned address.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-v6flt-")

    for flt in _ADDRESS_FILTERS:
        resp = ec2.describe_instances(Filters=[{"Name": flt, "Values": [_DOC_ADDRESS]}])
        assert resp["Reservations"] == [], (
            f"filter {flt}={_DOC_ADDRESS} must select no instance; got {resp['Reservations']!r}"
        )

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=_tagged("vpc", name),
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_when_free(
        ctx, lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")

    def _vpc_block():
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        done = [a["Ipv6CidrBlock"] for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
                if a["Ipv6CidrBlockState"]["State"] == "associated"]
        return done[0] if done else None

    vpc_block = ipaddress.ip_network(_poll(ctx, "the VPC's IPv6 block associating", _vpc_block))
    assert vpc_block.prefixlen == 56, f"Amazon-provided VPC block is {vpc_block}, expected a /56"
    subnet_block = next(vpc_block.subnets(new_prefix=64))

    zone = _zone_offering(ec2, _TYPE)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.63.1.0/24", Ipv6CidrBlock=str(subnet_block),
        AvailabilityZone=zone, TagSpecifications=_tagged("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _delete_when_free(
        ctx, lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")

    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real instance without inbound rules", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _delete_when_free(
        ctx, lambda: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    _shaped(sg_id, "sg")

    image_id = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        SecurityGroupIds=[sg_id], Ipv6AddressCount=1,
        TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
    )["Instances"][0]
    iid = launched["InstanceId"]
    ctx.on_cleanup(lambda i=iid: _terminate(ctx, ec2, i))
    _shaped(iid, "i")

    def _own_addresses():
        try:
            inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return None
            raise
        return [a["Ipv6Address"] for eni in inst.get("NetworkInterfaces", [])
                for a in eni.get("Ipv6Addresses", [])]

    addresses = _poll(ctx, "the launched instance's IPv6 address", _own_addresses)
    assert len(addresses) == 1, f"Ipv6AddressCount=1 gave the instance {addresses!r}"
    address = ipaddress.ip_address(addresses[0])
    assert address in subnet_block, f"instance address {address} is outside subnet {subnet_block}"

    for flt in _ADDRESS_FILTERS:
        hits = _poll(ctx, f"filter {flt} selecting the instance",
                     lambda f=flt: _instances_matching(ec2, f, str(address)))
        assert hits == [iid], f"filter {flt}=<own address> selected {len(hits)} instance(s): {hits!r}"

    neighbour = address + 1 if address + 1 in subnet_block else address - 1
    for flt in _ADDRESS_FILTERS:
        hits = _instances_matching(ec2, flt, str(neighbour))
        assert hits == [], f"filter {flt} on unassigned {neighbour} selected {hits!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
