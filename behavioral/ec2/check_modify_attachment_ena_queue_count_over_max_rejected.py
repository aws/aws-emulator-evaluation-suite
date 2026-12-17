"""modify-attachment-ena-queue-count-over-max-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-attachment-ena-queue-count-over-max-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum under test is the one this size documents
_KIND = "m8i.2xlarge"
_CEILING = 8
_ABOVE = 16  # the next power of 2 past the ceiling
_BELOW = 4
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _require_id(text: str, head: str) -> None:
    """Fail unless ``text`` has the EC2 id form ``<head>-<hex>``."""
    if not re.fullmatch(re.escape(head) + "-[0-9a-f]+", text or ""):
        raise AssertionError(f"{text!r} is not a {head}- id")


def _on_cleanup_raising(action, *missing: str):
    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return call


def _error_of(action) -> tuple[str, str]:
    """The code and message ``action`` is refused with; an accepted call fails the check."""
    try:
        answer = action()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change was accepted: {answer!r}")


def _labels(resource: str, name: str) -> list[dict]:
    return [{"ResourceType": resource,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _primary(ec2, instance_id: str) -> tuple[str | None, dict]:
    """The instance's state and its device-0 attachment; an id not yet readable is (None, {})."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None, {}
    if not res:
        return None, {}
    inst = res[0]["Instances"][0]
    nics = [n for n in inst.get("NetworkInterfaces", []) if n["Attachment"]["DeviceIndex"] == 0]
    return inst["State"]["Name"], (nics[0] if nics else {})


def _until_state(ec2, instance_id: str, target: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        state, nic = _primary(ec2, instance_id)
        if state == target:
            return nic
        if time.monotonic() > deadline:
            raise AssertionError(f"instance is {state!r} after {budget_s}s, waiting for {target!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a stopped m8i.2xlarge, setting the primary attachment to 16 ENA queues (over the
    per-interface maximum of 8) is refused and keeps the count; setting it to 4 takes effect.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} is {image!r}, not an AMI id"

    nic_card = ec2.describe_instance_types(
        InstanceTypes=[_KIND])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"][0]
    assert nic_card.get("MaximumEnaQueueCountPerInterface") == _CEILING, (
        f"{_KIND} publishes {nic_card.get('MaximumEnaQueueCountPerInterface')!r} queues per "
        f"interface at most, expected {_CEILING}"
    )
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_KIND]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_KIND}; offerings {sorted(offered)!r}"

    name = ctx.unique_name("sim2real-enamod-")
    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                            TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_on_cleanup_raising(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                       "InvalidVpcID.NotFound"))
    _require_id(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.8.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_on_cleanup_raising(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                       "InvalidSubnetID.NotFound"))
    _require_id(subnet_id, "subnet")

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_KIND, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": _CEILING}],
        TagSpecifications=_labels("instance", name) + _labels("volume", name),
    )["Instances"][0]["InstanceId"]

    def terminate() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _until_state(ec2, instance_id, "terminated", 420.0)

    ctx.on_cleanup(_on_cleanup_raising(terminate, "InvalidInstanceID.NotFound"))
    _require_id(instance_id, "i")
    _until_state(ec2, instance_id, "running", 300.0)
    ec2.stop_instances(InstanceIds=[instance_id])
    nic = _until_state(ec2, instance_id, "stopped", 420.0)
    assert nic.get("Attachment", {}).get("EnaQueueCount") == _CEILING, (
        f"the stopped instance's primary attachment reads {nic.get('Attachment')!r}, "
        f"expected EnaQueueCount {_CEILING}"
    )
    eni_id = nic["NetworkInterfaceId"]
    attachment_id = nic["Attachment"]["AttachmentId"]
    _require_id(eni_id, "eni")
    _require_id(attachment_id, "eni-attach")

    def set_queues(count: int):
        return ec2.modify_network_interface_attribute(
            NetworkInterfaceId=eni_id,
            Attachment={"AttachmentId": attachment_id, "EnaQueueCount": count},
        )

    refusal = _error_of(lambda: set_queues(_ABOVE))
    assert refusal == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card {nic_card['NetworkCardIndex']} "
        f"exceeds the maximum allowed value of {_CEILING}",
    ), f"setting {_ABOVE} ENA queues on the attachment gave {refusal!r}"
    kept = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Attachment"]
    assert kept.get("EnaQueueCount") == _CEILING, (
        f"after the refused change the attachment reads EnaQueueCount "
        f"{kept.get('EnaQueueCount')!r}, expected it unchanged at {_CEILING}"
    )

    set_queues(_BELOW)
    deadline = time.monotonic() + 120.0
    while True:
        on_eni = ec2.describe_network_interfaces(
            NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Attachment"]
        on_instance = _primary(ec2, instance_id)[1].get("Attachment", {})
        seen = (on_eni.get("EnaQueueCount"), on_instance.get("EnaQueueCount"))
        if seen == (_BELOW, _BELOW):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"(DescribeNetworkInterfaces, DescribeInstances) read EnaQueueCount {seen!r} "
                f"after it was set to {_BELOW}, not ({_BELOW}, {_BELOW})"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
