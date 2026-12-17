"""attach-network-interface-ena-queue-count-over-max-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-network-interface-ena-queue-count-over-max-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum under test is the one this size documents
_TYPE = "m8i.2xlarge"
_MAX_QUEUES = 8
# Queue counts must be powers of 2; this is the next valid count above the maximum.
_TOO_MANY = 16
_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _shaped(value: str, prefix: str) -> str:
    """``value`` when it is ``prefix`` plus hex, the documented EC2 id form; else a failure."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]+", value or ""), (
        f"expected a {prefix}- id, got {value!r}")
    return value


def _undo(fn, *gone: str):
    """Run ``fn`` at cleanup; any error but the named not-found codes propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` raised by ``fn``; returning normally is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the attach was accepted, returning {out!r}")


def _tags(kind: str, label: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]


def _zone(ec2) -> str:
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offers}
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    ready = sorted(z["ZoneName"] for z in zones if z["ZoneName"] in offered)
    assert ready, f"{_TYPE} is offered in no available zone; offered in {sorted(offered)!r}"
    return ready[0]


def _instance(ec2, instance_id: str) -> dict | None:
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        # A fresh instance id may not be readable yet.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _wait_state(ec2, instance_id: str, want: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        inst = _instance(ec2, instance_id)
        state = inst["State"]["Name"] if inst else None
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance reads {state!r}, not {want!r}, after {budget_s}s")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_state(ec2, instance_id, "terminated", 420.0)


def _eni(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


def _delete_eni(ec2, eni_id: str, budget_s: float = 180.0) -> None:
    """Delete the interface once its instance's termination has released it."""
    deadline = time.monotonic() + budget_s
    while _eni(ec2, eni_id)["Status"] != "available":
        if time.monotonic() > deadline:
            raise AssertionError(f"interface still attached after {budget_s}s")
        time.sleep(2)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Attaching an interface to a running m8i.2xlarge with 16 ENA queues, over its per-interface
    maximum of 8, is refused and leaves the interface detached; the same attach with 8 succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    image = ctx.client("ssm").get_parameter(Name=_AL2023)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AL2023} gave {image!r}, not an AMI id"

    label = ctx.unique_name("sim2real-enaattach-")
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=_tags("vpc", label))
    vpc_id = vpc["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.4.0/24", AvailabilityZone=_zone(ec2),
                            TagSpecifications=_tags("subnet", label))
    subnet_id = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                         "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{label} secondary",
        TagSpecifications=_tags("network-interface", label),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: _delete_eni(ec2, eni_id), "InvalidNetworkInterfaceID.NotFound"))
    _shaped(eni_id, "eni")

    launched = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tags("instance", label) + _tags("volume", label),
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_undo(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    _shaped(instance_id, "i")
    _wait_state(ec2, instance_id, "running", 300.0)

    card = ec2.describe_instance_types(
        InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"][0]
    assert card.get("MaximumEnaQueueCountPerInterface") == _MAX_QUEUES, (
        f"{_TYPE} card {card.get('NetworkCardIndex')!r} publishes a per-interface maximum of "
        f"{card.get('MaximumEnaQueueCountPerInterface')!r}, expected {_MAX_QUEUES}"
    )

    got = _refused(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1,
        EnaQueueCount=_TOO_MANY))
    assert got == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card {card['NetworkCardIndex']} "
        f"exceeds the maximum allowed value of {_MAX_QUEUES}",
    ), f"attaching with {_TOO_MANY} ENA queues gave {got!r}"
    after_refusal = _eni(ec2, eni_id)
    assert after_refusal["Status"] == "available" and "Attachment" not in after_refusal, (
        f"the refused attach left the interface {after_refusal['Status']!r} with attachment "
        f"{after_refusal.get('Attachment')!r}"
    )

    attachment_id = ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1,
        EnaQueueCount=_MAX_QUEUES)["AttachmentId"]
    _shaped(attachment_id, "eni-attach")

    deadline = time.monotonic() + 120.0
    while True:
        att = _eni(ec2, eni_id).get("Attachment") or {}
        if att.get("Status") == "attached":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the attach at the maximum never settled: {att!r}")
        time.sleep(2)
    assert (att["AttachmentId"], att["InstanceId"], att["DeviceIndex"]) == (
        attachment_id, instance_id, 1), f"the interface reads attachment {att!r}"
    assert att.get("EnaQueueCount") == _MAX_QUEUES, (
        f"the attached interface reads EnaQueueCount {att.get('EnaQueueCount')!r}, "
        f"expected {_MAX_QUEUES}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
