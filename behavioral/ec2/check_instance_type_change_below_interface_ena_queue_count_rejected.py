"""instance-type-change-below-interface-ena-queue-count-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-type-change-below-interface-ena-queue-count-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_LAUNCH_TYPE = "t3.micro"
# large-instance: the type is only set on a stopped instance and never runs
_LARGE_TYPE = "m6idn.16xlarge"
_SMALL_TYPE = "m6idn.xlarge"
_LARGE_QUEUES = 32  # documented per-interface maximum on m6idn.16xlarge


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}


def _common_zone(ec2, types: list[str]) -> str:
    """The first available zone in which every type in ``types`` is offered."""
    sets = []
    for itype in types:
        resp = ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [itype]}]
        )
        sets.append({o["Location"] for o in resp["InstanceTypeOfferings"]})
    common = set.intersection(*sets)
    available = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])
    zones = sorted(z["ZoneName"] for z in available["AvailabilityZones"] if z["ZoneName"] in common)
    assert zones, f"no available zone offers every one of {types!r}"
    return zones[0]


def _instance_type(ec2, instance_id: str) -> str:
    return ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="instanceType")["InstanceType"]["Value"]


def _queue_count(ec2, eni_id: str):
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return eni["Attachment"].get("EnaQueueCount")


def _poll(read, want, budget_s: float = 60.0):
    """``read()`` until it returns ``want`` or the budget ends; the last value read."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value == want or time.monotonic() > deadline:
            return value
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stopped instance whose interface holds 32 ENA queues cannot change to m6idn.xlarge, whose
    per-interface maximum is lower (InvalidInstanceAttributeValue); after a reset to the default it can.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    small_card = ec2.describe_instance_types(InstanceTypes=[_SMALL_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]
    small_max = small_card.get("MaximumEnaQueueCountPerInterface")
    assert isinstance(small_max, int) and small_max < _LARGE_QUEUES, (
        f"{_SMALL_TYPE} reports a per-interface maximum of {small_max!r}; the change needs one below {_LARGE_QUEUES}"
    )

    zone = _common_zone(ec2, [_LAUNCH_TYPE, _LARGE_TYPE, _SMALL_TYPE])
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image was found"
    image_id = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.65.0.0/16", TagSpecifications=[_tags("vpc", ctx.unique_name("sim2real-enatype-vpc-"))]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.65.0.0/24",
        AvailabilityZone=zone,
        TagSpecifications=[_tags("subnet", ctx.unique_name("sim2real-enatype-subnet-"))],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    name = ctx.unique_name("sim2real-enatype-")
    launched = ec2.run_instances(
        ImageId=image_id,
        InstanceType=_LAUNCH_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=[_tags("instance", name), _tags("volume", name)],
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ec2.stop_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_stopped").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200})

    # Only stopped types are changed; neither m6idn size ever runs.
    ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": _LARGE_TYPE})
    assert _instance_type(ec2, instance_id) == _LARGE_TYPE, f"the instance did not take {_LARGE_TYPE}"

    eni = [n for n in launched["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0][0]
    eni_id, attachment_id = eni["NetworkInterfaceId"], eni["Attachment"]["AttachmentId"]
    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, Attachment={"AttachmentId": attachment_id, "EnaQueueCount": _LARGE_QUEUES}
    )
    held = _poll(lambda: _queue_count(ec2, eni_id), _LARGE_QUEUES)
    assert held == _LARGE_QUEUES, f"the interface reports {held!r} ENA queues, expected {_LARGE_QUEUES}"

    def change_to_small():
        return ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": _SMALL_TYPE})

    got = _error(change_to_small)
    expected = (
        "InvalidInstanceAttributeValue",
        "The ENA queue count for an interface on network card 0 would exceed the maximum allowed value of "
        f"{small_max} for the new instance type",
    )
    assert got == expected, f"changing to {_SMALL_TYPE} with {_LARGE_QUEUES} queues answered {got!r}"
    kept = _instance_type(ec2, instance_id)
    assert kept == _LARGE_TYPE, f"after the refused change the instance reports {kept!r}, expected {_LARGE_TYPE!r}"
    still = _queue_count(ec2, eni_id)
    assert still == _LARGE_QUEUES, f"after the refused change the interface reports {still!r} queues"

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, Attachment={"AttachmentId": attachment_id, "DefaultEnaQueueCount": True}
    )
    reset = _poll(lambda: _queue_count(ec2, eni_id), None)
    assert reset is None, f"after the reset to default the interface still reports {reset!r} queues"

    change_to_small()
    final = _poll(lambda: _instance_type(ec2, instance_id), _SMALL_TYPE)
    assert final == _SMALL_TYPE, f"after the reset the change to {_SMALL_TYPE} left the type {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
