"""ena-queue-count-above-m8idn-12xlarge-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-m8idn-12xlarge-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_LAUNCH_TYPE = "t3.micro"
# large-instance: the type is only set on a stopped instance and never runs
_TARGET_TYPE = "m8idn.12xlarge"
_PER_INTERFACE_MAX = 64  # documented maximum ENA queues per interface for m8idn.12xlarge
_DEFAULT_PER_INTERFACE = 16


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


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _zone_for(ec2, *types: str) -> str:
    """An available zone offering every instance type named."""
    offered = None
    for itype in types:
        zones = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [itype]}]
            )["InstanceTypeOfferings"]
        }
        offered = zones if offered is None else offered & zones
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers all of {types!r}; common offerings were {sorted(offered)!r}"
    return usable[0]


def _amazon_linux_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "DescribeImages found no available Amazon Linux 2023 x86_64 image"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _attachment(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Attachment"]


def _until_queue_count(ec2, eni_id: str, want: int, budget_s: float = 60.0) -> dict:
    """Poll the interface until its attachment reports ``want`` queues; the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        attachment = _attachment(ec2, eni_id)
        if attachment.get("EnaQueueCount") == want or time.monotonic() > deadline:
            return attachment
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An m8idn.12xlarge interface accepts its documented maximum of 64 ENA queues and refuses 128,
    the next valid count, with InvalidParameterValue, leaving the accepted count in place.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")

    card = ec2.describe_instance_types(InstanceTypes=[_TARGET_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]
    assert card.get("MaximumEnaQueueCountPerInterface") == _PER_INTERFACE_MAX, (
        f"{_TARGET_TYPE} reports a per-interface maximum of {card.get('MaximumEnaQueueCountPerInterface')!r}, "
        f"documented as {_PER_INTERFACE_MAX}"
    )
    assert card.get("DefaultEnaQueueCountPerInterface") == _DEFAULT_PER_INTERFACE, (
        f"{_TARGET_TYPE} reports a per-interface default of {card.get('DefaultEnaQueueCountPerInterface')!r}, "
        f"documented as {_DEFAULT_PER_INTERFACE}"
    )

    zone = _zone_for(ec2, _LAUNCH_TYPE, _TARGET_TYPE)
    image_id = _amazon_linux_image(ec2)

    vpc_name = ctx.unique_name("sim2real-ena-vpc-")
    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=_tag_spec("vpc", vpc_name))["Vpc"][
        "VpcId"
    ]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.62.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=_tag_spec("subnet", ctx.unique_name("sim2real-ena-subnet-")),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    instance_name = ctx.unique_name("sim2real-ena-instance-")
    instance_id = ec2.run_instances(
        ImageId=image_id,
        InstanceType=_LAUNCH_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=_tag_spec("instance", instance_name) + _tag_spec("volume", instance_name),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ec2.stop_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_stopped").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200})

    # The stopped instance takes the target type without ever running as it.
    ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": _TARGET_TYPE})
    itype = ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="instanceType")["InstanceType"]["Value"]
    assert itype == _TARGET_TYPE, f"the stopped instance reports type {itype!r}, expected {_TARGET_TYPE!r}"

    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    primary = [n for n in instance["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0]
    assert len(primary) == 1, f"expected one primary interface, got {instance['NetworkInterfaces']!r}"
    eni_id = primary[0]["NetworkInterfaceId"]
    attachment_id = primary[0]["Attachment"]["AttachmentId"]

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, Attachment={"AttachmentId": attachment_id, "EnaQueueCount": _PER_INTERFACE_MAX}
    )
    at_max = _until_queue_count(ec2, eni_id, _PER_INTERFACE_MAX)
    assert at_max.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"after setting {_PER_INTERFACE_MAX} queues the attachment reports {at_max.get('EnaQueueCount')!r}"
    )

    over = _PER_INTERFACE_MAX * 2
    got = _error(
        lambda: ec2.modify_network_interface_attribute(
            NetworkInterfaceId=eni_id, Attachment={"AttachmentId": attachment_id, "EnaQueueCount": over}
        )
    )
    expected = (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {_PER_INTERFACE_MAX}",
    )
    assert got == expected, f"setting {over} queues on {_TARGET_TYPE} answered {got!r}"

    after = _attachment(ec2, eni_id)
    assert after.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"after the refused {over} the attachment reports {after.get('EnaQueueCount')!r}, "
        f"expected the accepted {_PER_INTERFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
