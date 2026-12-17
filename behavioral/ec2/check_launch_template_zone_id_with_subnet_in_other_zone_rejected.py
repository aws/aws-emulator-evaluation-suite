"""launch-template-zone-id-with-subnet-in-other-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-zone-id-with-subnet-in-other-zone-rejected"
GROUP = "placement"
SERVICES = ["ec2"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")
_GONE = (
    "InvalidVpcID.NotFound", "InvalidSubnetID.NotFound", "InvalidGroup.NotFound",
    "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException",
)


def _unless_gone(fn):
    """A cleanup that tolerates only the resource's own not-found answer and raises on the rest."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise

    return go


def _zone_pair(ec2) -> tuple[tuple[str, str], tuple[str, str]]:
    """(name, id) of two available zones where the instance type is offered."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}]):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    listed = ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    usable = sorted((z["ZoneName"], z["ZoneId"]) for z in listed if z["ZoneName"] in offered)
    assert len(usable) >= 2, f"two available zones offering {_TYPE} are needed, found {usable!r}"
    return usable[0], usable[1]


def _terminate(ctx, ec2, ids: list[str]) -> None:
    """Terminate and wait for every instance to read terminated before the network is removed."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + max(120.0, min((ctx.time_left() or 900.0), 540.0))
    while True:
        seen = {i["InstanceId"]: i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]}
        if seen and set(seen.values()) == {"terminated"}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated, network kept: {seen!r}")
        time.sleep(2)


def _run(ctx, ec2, **kwargs) -> dict:
    """RunInstances; whatever it launches is queued for termination at once."""
    resp = ec2.run_instances(**kwargs)
    started = [i["InstanceId"] for i in resp.get("Instances", [])]
    if started:
        ctx.on_cleanup(lambda started=started: _terminate(ctx, ec2, started))
    return resp


def _refusal(ctx, ec2, **kwargs) -> tuple[str, str]:
    """(code, message) of a refused RunInstances; an accepted one is cleaned up and fails the check."""
    try:
        resp = _run(ctx, ec2, **kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"RunInstances should have been refused; it started {resp.get('Instances')!r}")


def _listed_in(ec2, subnet_id: str) -> list[str]:
    """Instance ids DescribeInstances reports in the subnet, across pages."""
    ids = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]):
        ids += [i["InstanceId"] for r in page["Reservations"] for i in r["Instances"]]
    return ids


def _read_instance(ctx, ec2, instance_id: str) -> dict:
    """DescribeInstances for one new instance, retried while the launch is not yet readable."""
    deadline = time.monotonic() + max(60.0, min((ctx.time_left() or 900.0) - 300.0, 180.0))
    while True:
        try:
            return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{instance_id!r} never became readable through DescribeInstances")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template whose Placement holds only AvailabilityZoneId refuses a request subnet in
    another zone, dry run or launch, and starts nothing there; with a subnet in the template's zone
    the instance lands in the zone that id names."""
    ec2 = ctx.client("ec2")
    (zone_a, id_a), (zone_b, id_b) = _zone_pair(ec2)
    name = ctx.unique_name("sim2real-behav-ltzid")
    own = [{"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": own}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_unless_gone(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VPC id {vpc_id!r} has an unexpected form"
    subnets = {}
    for zone, cidr in ((zone_a, "10.73.1.0/24"), (zone_b, "10.73.2.0/24")):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone, TagSpecifications=[
            {"ResourceType": "subnet", "Tags": own}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_unless_gone(lambda sid=sid: ec2.delete_subnet(SubnetId=sid)))
        assert re.fullmatch(r"subnet-[0-9a-f]{17}", sid), f"subnet id {sid!r} has an unexpected form"
        subnets[zone] = sid
    group_id = ec2.create_security_group(GroupName=name, Description="no inbound rules", VpcId=vpc_id,
                                         TagSpecifications=[{"ResourceType": "security-group",
                                                             "Tags": own}])["GroupId"]
    ctx.on_cleanup(_unless_gone(lambda: ec2.delete_security_group(GroupId=group_id)))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), f"group id {group_id!r} has an unexpected form"

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": _TYPE,
                            "Placement": {"AvailabilityZoneId": id_a}},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": own}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_unless_gone(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id)))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"template id {template_id!r} has an unexpected form"
    stored = ec2.describe_launch_template_versions(LaunchTemplateId=template_id, Versions=["1"])[
        "LaunchTemplateVersions"][0]["LaunchTemplateData"].get("Placement")
    assert stored == {"AvailabilityZoneId": id_a}, f"the template must keep only the zone id, holds {stored!r}"

    request = {"LaunchTemplate": {"LaunchTemplateId": template_id, "Version": "1"},
               "MinCount": 1, "MaxCount": 1, "SecurityGroupIds": [group_id],
               "TagSpecifications": [{"ResourceType": kind, "Tags": own} for kind in ("instance", "volume")]}

    for attempt, kwargs in (("dry run", {"DryRun": True}), ("launch", {})):
        code, message = _refusal(ctx, ec2, SubnetId=subnets[zone_b], **kwargs, **request)
        assert code == "InvalidParameterValue", (
            f"{attempt} with a subnet in {zone_b!r} against template zone {id_a!r}: code {code!r} ({message!r})"
        )
        head = f"Value ({zone_a}) for parameter availabilityZone is invalid. Subnet '"
        tail = f"' is in the availability zone {zone_b}"
        assert message.startswith(head) and message.endswith(tail), (
            f"{attempt}: the message must name the requested zone {zone_a!r} and the subnet's zone "
            f"{zone_b!r}, got {message!r}"
        )
        named = message[len(head):-len(tail)]
        assert _SUBNET_ID.fullmatch(named), f"{attempt}: the message must name a subnet id, names {named!r}"
    leaked = _listed_in(ec2, subnets[zone_b])
    assert leaked == [], f"no instance may start in the refused subnet, DescribeInstances lists {leaked!r}"

    started = _run(ctx, ec2, SubnetId=subnets[zone_a], **request)["Instances"]
    assert len(started) == 1, f"the matching-zone launch must start exactly one instance: {started!r}"
    instance_id = started[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id {instance_id!r} has an unexpected form"
    where = _read_instance(ctx, ec2, instance_id)["Placement"]
    landed = (where.get("AvailabilityZone"), where.get("AvailabilityZoneId"))
    assert landed == (zone_a, id_a), f"the instance must report zone {(zone_a, id_a)!r}, reports {landed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
