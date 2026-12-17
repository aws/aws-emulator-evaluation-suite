"""ena-queue-count-above-m8a-metal-24xl-interface-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-m8a-metal-24xl-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCH_TYPE = "m8a.large"
_TARGET_TYPE = "m8a.metal-24xl"  # large-instance: set only while stopped, so it never runs
_PER_INTERFACE_MAX = 128


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zones(ec2, *types: str) -> list[str]:
    """The available zones offering every type in ``types``, in name order."""
    offered = None
    for want in types:
        here = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [want]}],
        )["InstanceTypeOfferings"]}
        offered = here if offered is None else offered & here
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = sorted(offered & up)
    assert usable, f"no available zone offers all of {types!r}: offered {sorted(offered)!r}"
    return usable


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    # The terminated waiter gives up on a still-pending instance, so poll the state instead.
    deadline = time.monotonic() + 300
    while True:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = resv[0]["Instances"][0]["State"]["Name"] if resv else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} 300 s after terminate")
        time.sleep(2)


def _primary_attachment(ec2, instance_id: str) -> dict:
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    enis = [n for n in inst["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0]
    assert len(enis) == 1, f"expected one primary interface, got {enis!r}"
    eni, attachment = enis[0]["NetworkInterfaceId"], enis[0]["Attachment"]
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), f"interface id {eni!r}"
    assert re.fullmatch(r"eni-attach-[0-9a-f]{8,17}", attachment["AttachmentId"]), (
        f"attachment id {attachment['AttachmentId']!r}")
    return {"eni": eni, **attachment}


def _queues_settle(ec2, instance_id: str, want: int) -> dict:
    """Poll the primary attachment until it reports ``want`` queues; the last read on timeout."""
    deadline = time.monotonic() + 120
    while True:
        att = _primary_attachment(ec2, instance_id)
        if att.get("EnaQueueCount") == want or time.monotonic() > deadline:
            return att
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """An m8a.metal-24xl interface accepts 128 ENA queues, its per-interface maximum,
    and refuses 256, leaving the accepted count in place.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("sim2real-enaq-")
    tag = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    zones = _zones(ec2, _LAUNCH_TYPE, _TARGET_TYPE)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    vpc = ec2.create_vpc(CidrBlock="10.93.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    instance = None
    refusals = []
    # One launch per zone: capacity for a type differs by zone and over time.
    for i, zone in enumerate(zones):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.93.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda sid=subnet: ec2.delete_subnet(SubnetId=sid),
                                 "InvalidSubnetID.NotFound"))
        try:
            instance = ec2.run_instances(
                ImageId=ami, InstanceType=_LAUNCH_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
                TagSpecifications=[{"ResourceType": "instance", "Tags": tag},
                                   {"ResourceType": "volume", "Tags": tag},
                                   {"ResourceType": "network-interface", "Tags": tag}],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            refusals.append(zone)
            continue
        ctx.on_cleanup(_teardown(lambda iid=instance: _terminate(ec2, iid),
                                 "InvalidInstanceID.NotFound"))
        break
    assert instance, f"no zone had {_LAUNCH_TYPE} capacity: tried {refusals!r}"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"instance id {instance!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ec2.stop_instances(InstanceIds=[instance])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 200})

    # A stopped instance changes type without running it, so the larger type uses no capacity.
    ec2.modify_instance_attribute(InstanceId=instance, InstanceType={"Value": _TARGET_TYPE})
    att = _primary_attachment(ec2, instance)

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=att["eni"],
        Attachment={"AttachmentId": att["AttachmentId"], "EnaQueueCount": _PER_INTERFACE_MAX})
    after_max = _queues_settle(ec2, instance, _PER_INTERFACE_MAX)
    assert after_max.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the interface reads {after_max.get('EnaQueueCount')!r} ENA queues after setting "
        f"{_PER_INTERFACE_MAX}")

    over = _PER_INTERFACE_MAX * 2
    code, msg = _error(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=att["eni"],
        Attachment={"AttachmentId": att["AttachmentId"], "EnaQueueCount": over}))
    want = ("The ENA queue count for an interface on network card 0 exceeds the maximum "
            f"allowed value of {_PER_INTERFACE_MAX}")
    assert (code, msg) == ("InvalidParameterValue", want), (
        f"setting {over} ENA queues was refused with {code!r}: {msg!r}")

    after_over = _primary_attachment(ec2, instance)
    assert after_over.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the refused change left {after_over.get('EnaQueueCount')!r} ENA queues, "
        f"not {_PER_INTERFACE_MAX}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
