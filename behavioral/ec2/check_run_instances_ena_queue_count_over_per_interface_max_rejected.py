"""run-instances-ena-queue-count-over-per-interface-max-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-ena-queue-count-over-per-interface-max-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum under test is the one this size documents
_TYPE = "m8i.2xlarge"
_PER_INTERFACE_MAX = 8
# Counts are powers of 2, so the smallest count above the maximum that is otherwise valid.
_OVER = 16
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _check_id(ident: str, prefix: str) -> None:
    """An EC2 id reads ``<prefix>-`` followed by lowercase hex."""
    assert re.fullmatch(f"{prefix}-[0-9a-f]+", ident or ""), (
        f"returned {prefix} id {ident!r} does not have the {prefix}-<hex> form")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the launch to be refused, but it returned {result!r}")


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _zone_offering(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {instance_type!r}; offerings: {sorted(offered)!r}"
    return usable[0]


def _instances_for_token(ec2, token: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "client-token", "Values": [token]}])
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _terminate_and_wait(ec2, instance_id: str, budget_s: float = 420.0) -> None:
    """Terminate, then poll until the instance reads terminated so its network can be deleted."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + budget_s
    while True:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = res[0]["Instances"][0]["State"]["Name"] if res else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after {budget_s}s of termination")
        time.sleep(2)


def _attachment_queue_count(ec2, instance_id: str, budget_s: float = 120.0) -> dict:
    """The primary interface's attachment, polled until DescribeInstances lists the interface."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            # A new instance id can read as unknown until it propagates.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            res = []
        nics = res[0]["Instances"][0].get("NetworkInterfaces", []) if res else []
        primary = [n for n in nics if n["Attachment"]["DeviceIndex"] == 0]
        if primary:
            return primary[0]["Attachment"]
        if time.monotonic() > deadline:
            raise AssertionError(f"instance listed no primary interface within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """m8i.2xlarge takes at most 8 ENA queues per interface: a launch asking 16 is refused and
    starts nothing, and the same launch asking 8 runs with 8 queues on its primary interface.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAM} resolved to {ami!r}, not an AMI id"

    types = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"]
    cards = types[0]["NetworkInfo"]["NetworkCards"]
    published = [c.get("MaximumEnaQueueCountPerInterface") for c in cards]
    card = cards[0]["NetworkCardIndex"]
    assert published == [_PER_INTERFACE_MAX], (
        f"{_TYPE} publishes per-interface ENA queue maxima {published!r}, "
        f"expected [{_PER_INTERFACE_MAX}]"
    )

    name = ctx.unique_name("sim2real-enaq-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _check_id(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=_zone_offering(ec2, _TYPE),
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _check_id(subnet_id, "subnet")

    def launch(queues: int, token: str):
        return ec2.run_instances(
            ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, ClientToken=token,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": queues}],
            TagSpecifications=_tag_spec("instance", name) + _tag_spec("volume", name),
        )

    over_token = ctx.unique_name("enaq-over-")
    try:
        got = _refusal(lambda: launch(_OVER, over_token))
    finally:
        for leaked in _instances_for_token(ec2, over_token):
            ctx.on_cleanup(lambda i=leaked["InstanceId"]: _terminate_and_wait(ec2, i))
    assert got == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card {card} exceeds the maximum "
        f"allowed value of {_PER_INTERFACE_MAX}",
    ), (
        f"asking {_OVER} ENA queues on {_TYPE} gave {got!r}"
    )
    started = _instances_for_token(ec2, over_token)
    assert started == [], f"the refused launch still started {len(started)} instance(s)"

    ok_token = ctx.unique_name("enaq-max-")
    reservation = launch(_PER_INTERFACE_MAX, ok_token)
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(ec2, instance_id),
                             "InvalidInstanceID.NotFound"))
    _check_id(instance_id, "i")

    attachment = _attachment_queue_count(ec2, instance_id)
    assert attachment.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the launched instance's primary interface reads EnaQueueCount "
        f"{attachment.get('EnaQueueCount')!r}, expected {_PER_INTERFACE_MAX}"
    )
    mine = [i["InstanceId"] for i in _instances_for_token(ec2, ok_token)]
    assert mine == [instance_id], f"the client token lists {len(mine)} instance(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
