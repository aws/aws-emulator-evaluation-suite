"""ena-queue-count-change-on-an-attached-interface-needs-a-stopped-instance."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ena-queue-count-change-on-an-attached-interface-needs-a-stopped-instance'
GROUP = 'network-interfaces'
SERVICES = ['ec2']

_TYPE = "m6id.large"
_LAUNCHED = 2
_CHANGED = 1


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
    raise AssertionError(f"expected the change to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Changing the ENA queue count of an attached interface is refused while the instance runs
    and leaves the count as launched; once it is stopped the change applies and survives a start.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-enaq-stop-")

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

    def tag_spec(kind: str) -> dict:
        return {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                                {"Key": "sim2real", "Value": name}]}

    vpc_id = ec2.create_vpc(
        CidrBlock="10.234.0.0/16", TagSpecifications=[tag_spec("vpc")]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.234.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[tag_spec("subnet")],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))

    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": _LAUNCHED}],
        TagSpecifications=[tag_spec("instance"), tag_spec("volume"),
                           tag_spec("network-interface")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    def attachment() -> dict:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        interfaces = found["NetworkInterfaces"]
        assert len(interfaces) == 1, f"instance has {len(interfaces)} interfaces, expected 1"
        return {"eni": interfaces[0]["NetworkInterfaceId"], **interfaces[0]["Attachment"]}

    launched = attachment()
    assert launched.get("EnaQueueCount") == _LAUNCHED, (
        f"launched attachment reports EnaQueueCount {launched.get('EnaQueueCount')!r}"
    )

    def change():
        return ec2.modify_network_interface_attribute(
            NetworkInterfaceId=launched["eni"],
            Attachment={"AttachmentId": launched["AttachmentId"], "EnaQueueCount": _CHANGED},
        )

    code, message = _refusal(change)
    assert code == "IncorrectInstanceState", f"changing queues on a running instance gave {code!r}"
    expected = f"The instance '{instance_id}' is not in the 'stopped' state."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    kept = ec2.describe_network_interfaces(NetworkInterfaceIds=[launched["eni"]])[
        "NetworkInterfaces"][0]["Attachment"]
    assert kept.get("EnaQueueCount") == _LAUNCHED, (
        f"after the refused change the interface reports {kept.get('EnaQueueCount')!r}, "
        f"expected the launched {_LAUNCHED}"
    )

    ec2.stop_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    change()

    # DescribeInstances may lag the interface's own record; the wait is bounded, never graded.
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 300.0))
    deadline = time.monotonic() + cap
    while attachment().get("EnaQueueCount") != _CHANGED and time.monotonic() < deadline:
        time.sleep(2)

    ec2.start_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    applied = attachment()
    assert applied["AttachmentId"] == launched["AttachmentId"], (
        "the change replaced the attachment instead of updating it"
    )
    assert applied.get("EnaQueueCount") == _CHANGED, (
        f"after the change and a restart the attachment reports "
        f"{applied.get('EnaQueueCount')!r}, expected {_CHANGED}"
    )
    seen = ec2.describe_network_interfaces(NetworkInterfaceIds=[launched["eni"]])[
        "NetworkInterfaces"][0]["Attachment"]
    assert seen.get("EnaQueueCount") == _CHANGED, (
        f"the interface reports EnaQueueCount {seen.get('EnaQueueCount')!r}, expected {_CHANGED}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
