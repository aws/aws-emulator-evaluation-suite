"""attach-network-interface-ena-queue-count-over-interface-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-network-interface-ena-queue-count-over-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8a.xlarge"
_PER_INTERFACE_MAX = 4
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _retrying(delete, gone: str, busy: str) -> None:
    """Delete once ``busy`` clears, at most ten attempts with backoff; ``gone`` means done."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _rejection(fn):
    """``(code, message)`` from the ClientError ``fn`` raises; an accepted call fails loudly."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the attachment should have been refused, it returned {result!r}")


def _instance(ec2, instance_id: str) -> dict:
    """The instance record, retrying the brief not-found that follows a fresh launch."""
    for _ in range(15):
        try:
            return ec2.describe_instances(
                InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        time.sleep(2)
    raise AssertionError(f"launched instance {instance_id} never became describable")


def _until_state(ec2, instance_id: str, state: str, budget_s: float = 600) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        now = _instance(ec2, instance_id)["State"]["Name"]
        if now == state:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{instance_id} stayed {now!r}, never reached {state!r}")
        time.sleep(2)


def _end_instance(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _until_state(ec2, instance_id, "terminated")


def _eni(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Attaching an interface to a running m8a.xlarge with 8 ENA queues, over the per-interface
    maximum of 4, is refused and leaves the interface unattached; 4 queues attach and read back.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-att-")
    labels = [{"Key": "sim2real", "Value": marker}]

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public AMI parameter gave {ami!r}"
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    open_zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    zones = sorted(offered & open_zones)
    assert zones, f"no available zone offers {_TYPE}: offered {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.221.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retrying(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                     "InvalidVpcID.NotFound", "DependencyViolation"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.221.16.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retrying(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                     "InvalidSubnetID.NotFound", "DependencyViolation"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    # Created before the instance so that, in LIFO cleanup, it is deleted after termination.
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{marker} secondary interface",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": labels}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]{17}", eni_id), f"network interface id {eni_id!r}"
    ctx.on_cleanup(lambda: _retrying(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
        "InvalidNetworkInterfaceID.NotFound", "InvalidNetworkInterface.InUse"))

    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": kind, "Tags": labels}
                           for kind in ("instance", "volume", "network-interface")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _end_instance(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id {instance_id!r}"
    _until_state(ec2, instance_id, "running")

    doubled = _PER_INTERFACE_MAX * 2
    got = _rejection(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=doubled))
    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    )
    assert got == expected, f"attaching with EnaQueueCount={doubled}: expected {expected!r}, got {got!r}"

    after_refusal = _eni(ec2, eni_id)
    assert after_refusal["Status"] == "available" and "Attachment" not in after_refusal, (
        f"the refused attach must leave the interface unattached, it reads "
        f"status={after_refusal['Status']!r} attachment={after_refusal.get('Attachment')!r}"
    )

    attachment_id = ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1,
        EnaQueueCount=_PER_INTERFACE_MAX)["AttachmentId"]
    assert re.fullmatch(r"eni-attach-[0-9a-f]{17}", attachment_id), (
        f"attachment id {attachment_id!r}"
    )

    deadline = time.monotonic() + 180
    while True:
        att = _eni(ec2, eni_id).get("Attachment") or {}
        if att.get("Status") == "attached":
            break
        assert time.monotonic() < deadline, f"interface never reached attached: {att!r}"
        time.sleep(2)
    assert att.get("AttachmentId") == attachment_id and att.get("InstanceId") == instance_id, (
        f"the attachment read back {att!r} is not the one AttachNetworkInterface returned"
    )
    assert att.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the attachment must carry EnaQueueCount={_PER_INTERFACE_MAX}, read {att!r}"
    )
    assert att.get("DeviceIndex") == 1, f"the attachment must sit at device index 1, read {att!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
