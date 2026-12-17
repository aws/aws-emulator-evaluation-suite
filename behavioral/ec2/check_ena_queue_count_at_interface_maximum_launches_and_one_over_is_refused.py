"""ena-queue-count-at-interface-maximum-launches-and-one-over-is-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ena-queue-count-at-interface-maximum-launches-and-one-over-is-refused'
GROUP = 'network-interfaces'
SERVICES = ['ec2']

_TYPE = "m6id.large"
_PER_INTERFACE_MAX = 2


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the launch to be refused, but it succeeded: {result!r}")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out the interfaces a terminated instance is still releasing."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _instances_tagged(ec2, value: str) -> list[str]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [value]}]
    )
    return [
        i["InstanceId"]
        for page in pages
        for r in page["Reservations"]
        for i in r["Instances"]
        if i["State"]["Name"] != "terminated"
    ]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An m6id.large launches with 2 ENA queues on its interface, its per-interface maximum, and the
    attachment reports 2; asking for 3 is refused with InvalidParameterValue and launches nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-enaq-")

    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image is published in this Region"
    image_id = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    def tag_spec(kind: str, value: str) -> dict:
        return {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": value},
                                                {"Key": "sim2real", "Value": value}]}

    vpc_id = ec2.create_vpc(
        CidrBlock="10.233.0.0/16", TagSpecifications=[tag_spec("vpc", name)]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.233.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[tag_spec("subnet", name)],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))

    def launch(queues: int, marker: str):
        return ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": queues}],
            TagSpecifications=[tag_spec("instance", marker), tag_spec("volume", marker),
                               tag_spec("network-interface", marker)],
        )

    over_marker = f"{name}-over"
    over = _PER_INTERFACE_MAX + 1
    code, message = _refusal(lambda: launch(over, over_marker))
    assert code == "InvalidParameterValue", f"{over} ENA queues on {_TYPE} gave {code!r}"
    expected = (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    leaked = _instances_tagged(ec2, over_marker)
    for stray in leaked:
        ctx.on_cleanup(lambda i=stray: _terminate(ec2, i))
    assert leaked == [], f"the refused launch still left {len(leaked)} instance(s)"

    instance_id = launch(_PER_INTERFACE_MAX, name)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    interfaces = found["NetworkInterfaces"]
    assert len(interfaces) == 1, f"instance has {len(interfaces)} interfaces, expected 1"
    attached = interfaces[0]["Attachment"]
    assert attached.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"instance attachment reports EnaQueueCount {attached.get('EnaQueueCount')!r}, "
        f"expected {_PER_INTERFACE_MAX}"
    )

    eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[interfaces[0]["NetworkInterfaceId"]]
    )["NetworkInterfaces"][0]
    assert eni["Attachment"]["InstanceId"] == instance_id, (
        "the interface's attachment names a different instance than the one launched"
    )
    assert eni["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the interface reports EnaQueueCount {eni['Attachment'].get('EnaQueueCount')!r}, "
        f"expected {_PER_INTERFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
