"""delete-on-termination-for-an-unmapped-device-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-on-termination-for-an-unmapped-device-rejected"
GROUP = "instance-block-devices"
SERVICES = ["ec2"]

_UNMAPPED = "/dev/sdk"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                           {"Key": "Name", "Value": name}]}


def _zone_for(ec2, instance_type: str) -> str:
    """An available zone of this Region that offers ``instance_type``."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    ):
        offered.update(o["Location"] for o in page["InstanceTypeOfferings"])
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {instance_type!r}; offered: {sorted(offered)!r}"
    return zones[0]


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _root_mapping(inst: dict) -> dict:
    root = inst["RootDeviceName"]
    found = [m for m in inst.get("BlockDeviceMappings", []) if m["DeviceName"] == root]
    assert len(found) == 1, f"no single mapping for root device {root!r}: {inst.get('BlockDeviceMappings')!r}"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyInstanceAttribute refuses a DeleteOnTermination change for a device the instance does not
    map and leaves the mappings as they were; the same change on the root device is applied.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceAttribute.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-dotdev-")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    wait_s = max(60.0, min(600.0, left / 3))

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16",
                            TagSpecifications=[_tags("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=[_tags("subnet", name)],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[_tags("instance", name), _tags("volume", name)],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(ec2, instance_id),
                             "InvalidInstanceID.NotFound"))

    # The waiter also rides out the not-found answer a just-launched instance can give.
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": int(wait_s / 2)})
    inst = _instance(ec2, instance_id)
    root_device = inst["RootDeviceName"]
    volume_id = _root_mapping(inst)["Ebs"]["VolumeId"]

    def _delete_root_volume() -> None:
        # The control leg keeps the root volume past the terminate, so it is deleted after it.
        _terminate_and_wait(ec2, instance_id)
        ec2.delete_volume(VolumeId=volume_id)

    ctx.on_cleanup(_teardown(_delete_root_volume, "InvalidVolume.NotFound"))

    before = {m["DeviceName"]: m["Ebs"]["DeleteOnTermination"] for m in inst["BlockDeviceMappings"]}
    assert before == {root_device: True}, (
        f"the launched instance must map only its root device, deleted on terminate: {before!r}"
    )
    assert _UNMAPPED != root_device, f"the unmapped device name collides with the root {root_device!r}"

    got = _refusal(lambda: ec2.modify_instance_attribute(
        InstanceId=instance_id,
        BlockDeviceMappings=[{"DeviceName": _UNMAPPED, "Ebs": {"DeleteOnTermination": False}}],
    ))
    assert got == ("InvalidInstanceAttributeValue", f"No device is currently mapped at {_UNMAPPED}"), (
        f"a DeleteOnTermination change for the unmapped {_UNMAPPED} answered {got!r}"
    )

    after = {m["DeviceName"]: m["Ebs"]["DeleteOnTermination"]
             for m in _instance(ec2, instance_id)["BlockDeviceMappings"]}
    assert after == before, f"the refused change altered the mappings: {before!r} -> {after!r}"

    ec2.modify_instance_attribute(
        InstanceId=instance_id,
        BlockDeviceMappings=[{"DeviceName": root_device, "Ebs": {"DeleteOnTermination": False}}],
    )
    applied = _until(lambda: {m["DeviceName"]: m["Ebs"]["DeleteOnTermination"]
                              for m in _instance(ec2, instance_id)["BlockDeviceMappings"]},
                     lambda m: m == {root_device: False},
                     "the root mapping reporting DeleteOnTermination False", 120)
    assert _UNMAPPED not in applied, f"the refused device appeared in the mappings: {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
