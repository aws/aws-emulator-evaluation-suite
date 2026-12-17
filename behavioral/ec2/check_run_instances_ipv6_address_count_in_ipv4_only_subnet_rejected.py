"""run-instances-ipv6-address-count-in-ipv4-only-subnet-rejected."""

from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-ipv6-address-count-in-ipv4-only-subnet-rejected"
GROUP = "instance-ipv6"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_REFUSAL = ("InvalidParameterValue", "Subnet does not contain any IPv6 CIDR block ranges")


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


def _live_tagged(ec2, name: str) -> list[str]:
    """Ids of instances carrying this run's Name tag that are not terminated."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:Name", "Values": [name]},
        {"Name": "instance-state-name",
         "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}])
    return sorted(i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances asking for an IPv6 address in a subnet without an IPv6 block is refused and
    launches nothing; once the subnet gets a /64, the identical request launches with one address.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-v6only-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.65.0.0/16", AmazonProvidedIpv6CidrBlock=True,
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
    subnet_block = next(vpc_block.subnets(new_prefix=64))

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.65.1.0/24", AvailabilityZone=_zone_offering(ec2, _TYPE),
        TagSpecifications=_tagged("subnet", name),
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

    def _launch():
        return ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
            SecurityGroupIds=[sg_id], Ipv6AddressCount=1,
            TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
        )["Instances"][0]

    try:
        accepted = _launch()
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda i=accepted["InstanceId"]: _terminate(ctx, ec2, i))
        raise AssertionError("an IPv6 address was granted in a subnet with no IPv6 block")
    assert refusal == _REFUSAL, f"refusal was {refusal!r}, expected {_REFUSAL!r}"
    leaked = _live_tagged(ec2, name)
    assert leaked == [], f"the refused launch still left {len(leaked)} instance(s): {leaked!r}"

    ec2.associate_subnet_cidr_block(SubnetId=subnet_id, Ipv6CidrBlock=str(subnet_block))

    def _subnet_block():
        subnet = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
        return [a["Ipv6CidrBlock"] for a in subnet.get("Ipv6CidrBlockAssociationSet", [])
                if a["Ipv6CidrBlockState"]["State"] == "associated"]

    assert _poll(ctx, "the subnet's IPv6 block associating", _subnet_block) == [
        str(subnet_block)], "the subnet does not report the associated /64"

    launched = _launch()
    iid = launched["InstanceId"]
    ctx.on_cleanup(lambda i=iid: _terminate(ctx, ec2, i))
    _shaped(iid, "i")
    granted = [a["Ipv6Address"] for eni in launched["NetworkInterfaces"]
               for a in eni.get("Ipv6Addresses", [])]
    assert len(granted) == 1 and ipaddress.ip_address(granted[0]) in subnet_block, (
        f"the identical launch after the /64 was added got IPv6 addresses {granted!r}, "
        f"expected one inside {subnet_block}"
    )
    live = _poll(ctx, "the launched instance listing by tag", lambda: _live_tagged(ec2, name))
    assert live == [iid], f"instances carrying the run's tag: {live!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
