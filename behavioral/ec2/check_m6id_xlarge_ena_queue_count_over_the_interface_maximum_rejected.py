"""m6id-xlarge-ena-queue-count-over-the-interface-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6id-xlarge-ena-queue-count-over-the-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

INSTANCE_TYPE = "m6id.xlarge"
DOCUMENTED_PER_INTERFACE = 4
AL2023_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _describe(ec2, instance_id: str) -> list:
    """The instance's reservations; empty while a new id is not yet visible to reads."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return []
        raise


def _terminate(ec2, instance_id: str) -> None:
    """Terminate one instance and wait, bounded, until it reports terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 420
    while True:
        found = _describe(ec2, instance_id)
        states = [i["State"]["Name"] for r in found for i in r["Instances"]]
        if states == ["terminated"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {states!r} after 420 s")
        time.sleep(2)


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting with backoff while a terminated instance's interface lets go."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _launch(ec2, image: str, subnet: str, queues: int, label: str) -> dict:
    """RunInstances with one interface carrying ``queues`` ENA queues, tagged ``label``."""
    return ec2.run_instances(
        ImageId=image, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": queues}],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances on m6id.xlarge refuses 8 ENA queues on an interface with InvalidParameterValue,
    launching nothing, while 4, the published per-interface maximum, launches with 4 queues.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-ena-m6id-")
    refused_label = f"{label}-over"

    published = ec2.describe_instance_types(InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"]
    assert len(published) == 1, f"DescribeInstanceTypes returned {len(published)} entries"
    cards = published[0]["NetworkInfo"]["NetworkCards"]
    assert [c["NetworkCardIndex"] for c in cards] == [0], f"network cards {cards!r}"
    per_interface = cards[0]["MaximumEnaQueueCountPerInterface"]
    assert per_interface == DOCUMENTED_PER_INTERFACE, (
        f"published per-interface maximum {per_interface!r}, documented {DOCUMENTED_PER_INTERFACE}"
    )

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    image = ssm.get_parameter(Name=AL2023_X86)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"the public image parameter held {image!r}"

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                 {"Key": "Name", "Value": label}]}]

    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"VpcId {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.64.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"SubnetId {subnet!r}"

    over = per_interface * 2
    try:
        wrongly = _launch(ec2, image, subnet, over, refused_label)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ids = [i["InstanceId"] for i in wrongly["Instances"]]
        for iid in ids:
            ctx.on_cleanup(lambda iid=iid: _terminate(ec2, iid))
        raise AssertionError(f"{over} queues on one interface launched {len(ids)} instance(s)")
    assert got == ("InvalidParameterValue",
                   "The ENA queue count for an interface on network card 0 exceeds the maximum "
                   f"allowed value of {per_interface}"), f"{over} queues on one interface gave {got!r}"
    stray = ec2.describe_instances(Filters=[{"Name": "tag:sim2real", "Values": [refused_label]}])
    assert stray["Reservations"] == [], f"the refused launch left {stray['Reservations']!r}"

    instance = _launch(ec2, image, subnet, per_interface, label)["Instances"][0]
    instance_id = instance["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"InstanceId {instance_id!r}"

    deadline = time.monotonic() + 120
    while True:
        res = _describe(ec2, instance_id)
        nics = [n for r in res for i in r["Instances"] for n in i.get("NetworkInterfaces", [])]
        if nics and "EnaQueueCount" in nics[0].get("Attachment", {}):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no attachment queue count on {instance_id} after 120 s: {nics!r}")
        time.sleep(2)
    assert len(nics) == 1, f"instance has {len(nics)} interfaces, expected 1"
    queues = nics[0]["Attachment"]["EnaQueueCount"]
    assert queues == per_interface, f"DescribeInstances shows {queues!r} queues, sent {per_interface}"
    eni_id = nics[0]["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"interface id {eni_id!r}"

    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"]
    assert len(eni) == 1, f"DescribeNetworkInterfaces returned {len(eni)} interfaces"
    assert eni[0]["Attachment"].get("InstanceId") == instance_id, (
        f"interface attached to {eni[0]['Attachment'].get('InstanceId')!r}"
    )
    eni_queues = eni[0]["Attachment"].get("EnaQueueCount")
    assert eni_queues == per_interface, (
        f"DescribeNetworkInterfaces shows {eni_queues!r} queues, sent {per_interface}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
