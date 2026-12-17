"""ena-queue-count-over-the-m8gb-large-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-over-the-m8gb-large-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gb.large"
_PER_INTERFACE_MAX = 2
_ARM_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _zone_for(ec2, zones) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = [z for z in zones if z in offered and z in up]
    assert usable, f"no available zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    return usable[0]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_eni(ec2, eni_id: str) -> None:
    deadline = time.monotonic() + 240
    while True:
        status = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])[
            "NetworkInterfaces"
        ][0]["Status"]
        if status == "available":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"interface still {status!r} after its instance terminated")
        time.sleep(2)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _wait_attached(ec2, instance_id: str, device: int) -> dict:
    deadline = time.monotonic() + 180
    while True:
        inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        for ni in inst.get("NetworkInterfaces", []):
            att = ni.get("Attachment", {})
            if att.get("DeviceIndex") == device and att.get("Status") == "attached":
                return ni
        if time.monotonic() > deadline:
            raise AssertionError(f"device {device} never reached attached on the instance")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On m8gb.large an interface takes at most 2 ENA queues: 2 launches and attaches, 3 is refused
    at launch for the maximum and at attach as no power of 2, 4 at attach for the maximum, and a
    refusal leaves no instance or attachment behind.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    zone = _zone_for(ec2, net.availability_zones)
    subnet = net.subnets[zone]
    marker = ctx.unique_name("sim2real-enaq-")

    sg = ec2.create_security_group(
        GroupName=marker, Description="sim2real ENA queue count check", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": marker}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))

    eni = ec2.create_network_interface(
        SubnetId=subnet, Groups=[sg], Description=f"{marker} secondary",
        TagSpecifications=[{"ResourceType": "network-interface",
                            "Tags": [{"Key": "sim2real", "Value": marker}]}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _delete_eni(ec2, eni), "InvalidNetworkInterfaceID.NotFound"))

    def launch(count: int, role: str):
        return ec2.run_instances(
            ImageId=_ARM_AMI, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            ClientToken=f"{marker}-{role}",
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                                "AssociatePublicIpAddress": False, "EnaQueueCount": count}],
            TagSpecifications=[{"ResourceType": "instance",
                                "Tags": [{"Key": "sim2real", "Value": marker},
                                         {"Key": "sim2real-role", "Value": role}]}],
        )

    instance_id = launch(_PER_INTERFACE_MAX, "at-limit")["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    over = _PER_INTERFACE_MAX + 1
    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    )
    got = _refusal(lambda: launch(over, "over-limit"))
    assert got == expected, f"launching with {over} ENA queues gave {got!r}, expected {expected!r}"

    stray = [
        i["InstanceId"]
        for r in ec2.describe_instances(
            Filters=[{"Name": "tag:sim2real", "Values": [marker]},
                     {"Name": "tag:sim2real-role", "Values": ["over-limit"]}]
        )["Reservations"]
        for i in r["Instances"]
    ]
    assert stray == [], f"the refused launch left {len(stray)} instance(s) behind"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    primary = _wait_attached(ec2, instance_id, 0)
    assert primary["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the primary interface reports {primary['Attachment'].get('EnaQueueCount')!r} ENA "
        f"queues, expected {_PER_INTERFACE_MAX}"
    )

    # At attach, a count that is not a power of 2 is refused for that before the maximum applies.
    not_pow2 = ("InvalidParameterValue", "The ENA queue count specified must be a power of 2")
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=over))
    assert got == not_pow2, f"attaching with {over} ENA queues gave {got!r}, expected {not_pow2!r}"
    doubled = _PER_INTERFACE_MAX * 2
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=doubled))
    assert got == expected, (
        f"attaching with {doubled} ENA queues gave {got!r}, expected {expected!r}"
    )
    left = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert left["Status"] == "available" and "Attachment" not in left, (
        f"the refused attach left the interface {left['Status']!r} with "
        f"attachment {left.get('Attachment')!r}"
    )

    ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=1,
        EnaQueueCount=_PER_INTERFACE_MAX,
    )
    secondary = _wait_attached(ec2, instance_id, 1)
    assert secondary["NetworkInterfaceId"] == eni, "device 1 is not the interface attached"
    assert secondary["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the attached interface reports {secondary['Attachment'].get('EnaQueueCount')!r} ENA "
        f"queues, expected {_PER_INTERFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
