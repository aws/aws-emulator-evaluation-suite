"""launch-ena-queue-count-not-power-of-two-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-ena-queue-count-not-power-of-two-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_FAMILY_SIZE = "m8i.xlarge"
_PER_NIC_LIMIT = 4
_ODD = 3  # under the limit, but not a power of 2
_EVEN = 2
_IMAGE = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _id_like(found: str, kind: str) -> None:
    """EC2 ids are the resource prefix, a dash and hex digits."""
    assert re.fullmatch(kind + r"-[0-9a-f]+", found or ""), f"{kind} id came back as {found!r}"


def _cleanup(step, *absent_codes: str):
    def do() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return do


def _rejection(step) -> tuple[str, str]:
    """What ``step`` is refused with, as (code, message); acceptance fails the check."""
    try:
        reply = step()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the launch went through: {reply!r}")


def _tagged(resource: str, name: str) -> list[dict]:
    return [{"ResourceType": resource,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _by_token(ec2, token: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "client-token", "Values": [token]}])
    return [i for page in pages for r in page["Reservations"] for i in r["Instances"]]


def _read(ec2, instance_id: str) -> dict | None:
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None  # a just-launched id can be unreadable for a moment
        raise
    return res[0]["Instances"][0] if res else None


def _gone(ec2, instance_id: str, budget_s: float = 420.0) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + budget_s
    while True:
        inst = _read(ec2, instance_id)
        if inst is None or inst["State"]["Name"] == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {inst['State']['Name']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ENA queue count must be a power of 2: launching m8i.xlarge with 3 queues, under its
    per-interface maximum of 4, is refused and starts nothing, while 2 queues launches.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_IMAGE)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_IMAGE} holds {ami!r}, not an AMI id"
    card = ec2.describe_instance_types(
        InstanceTypes=[_FAMILY_SIZE])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"][0]
    assert card.get("MaximumEnaQueueCountPerInterface") == _PER_NIC_LIMIT, (
        f"{_FAMILY_SIZE} publishes a per-interface queue maximum of "
        f"{card.get('MaximumEnaQueueCountPerInterface')!r}, expected {_PER_NIC_LIMIT}"
    )

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_FAMILY_SIZE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"{_FAMILY_SIZE} is offered in no available zone: {sorted(offered)!r}"

    name = ctx.unique_name("sim2real-enapow-")
    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _id_like(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.2.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                            "InvalidSubnetID.NotFound"))
    _id_like(subnet_id, "subnet")

    def start(count: int, token: str):
        return ec2.run_instances(
            ImageId=ami, InstanceType=_FAMILY_SIZE, MinCount=1, MaxCount=1, ClientToken=token,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": count}],
            TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
        )

    odd_token = ctx.unique_name("enapow-odd-")
    try:
        refused = _rejection(lambda: start(_ODD, odd_token))
    finally:
        for stray in _by_token(ec2, odd_token):
            ctx.on_cleanup(lambda sid=stray["InstanceId"]: _gone(ec2, sid))
    assert refused == (
        "InvalidParameterValue", "The ENA queue count specified must be a power of 2"
    ), (
        f"launching with {_ODD} ENA queues gave {refused!r}"
    )
    strays = _by_token(ec2, odd_token)
    assert strays == [], f"the refused launch left {len(strays)} instance(s) behind"

    even_token = ctx.unique_name("enapow-even-")
    instance_id = start(_EVEN, even_token)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_cleanup(lambda: _gone(ec2, instance_id), "InvalidInstanceID.NotFound"))
    _id_like(instance_id, "i")

    deadline = time.monotonic() + 120.0
    while True:
        inst = _read(ec2, instance_id) or {}
        primary = [n for n in inst.get("NetworkInterfaces", [])
                   if n["Attachment"]["DeviceIndex"] == 0]
        if primary:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the launched instance listed no primary interface in 120 s")
        time.sleep(2)
    queues = primary[0]["Attachment"].get("EnaQueueCount")
    assert queues == _EVEN, f"the primary interface reads EnaQueueCount {queues!r}, not {_EVEN}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
