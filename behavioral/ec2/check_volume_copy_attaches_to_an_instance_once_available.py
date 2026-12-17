"""volume-copy-attaches-to-an-instance-once-available."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-copy-attaches-to-an-instance-once-available"
GROUP = "state-machine"
SERVICES = ["ec2"]

_KIND = "t3.micro"
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_DEVICE = "/dev/sdf"
_SIZE_GIB = 1


def _await(fetch, satisfied, goal, within_s=300.0):
    """Fetch until ``satisfied`` holds and return the value; raise with ``goal`` and the last value."""
    deadline = time.monotonic() + within_s
    while True:
        current = fetch()
        if satisfied(current):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"{goal}: still not reached after {within_s:.0f}s, last {current!r}")
        time.sleep(2)


def _swallow_missing(undo, *codes):
    """Teardown wrapper: the listed not-found codes mean done, every other refusal raises."""

    def runner():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return runner


def _volume(ec2, volume_id):
    return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]


def _available_zone(ec2):
    offers = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_KIND]}],
        )["InstanceTypeOfferings"]
    }
    open_zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offers
    )
    assert open_zones, f"no available zone in this Region offers {_KIND}: {sorted(offers)!r}"
    return open_zones[0]


def _detach_then_delete(ec2, volume_id):
    """Detach the copy if it is still attached, wait for it to come free, then delete it."""
    if _volume(ec2, volume_id)["Attachments"]:
        ec2.detach_volume(VolumeId=volume_id)
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200})
    ec2.delete_volume(VolumeId=volume_id)


def _end_instance(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CopyVolumes copy is a new volume in the source's zone with the source's size, and once
    available it attaches to an instance there, which then lists the copy at the device named.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CopyVolumes.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-volcopy-")
    stamp = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    zone = _available_zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.93.0.0/16",
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": stamp}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow_missing(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.93.4.0/24", AvailabilityZone=zone,
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": stamp}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow_missing(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))

    source_id = ec2.create_volume(AvailabilityZone=zone, Size=_SIZE_GIB, VolumeType="gp3",
                                  TagSpecifications=[{"ResourceType": "volume", "Tags": stamp}])["VolumeId"]
    ctx.on_cleanup(_swallow_missing(lambda v=source_id: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", source_id), f"source volume id shape {source_id!r}"

    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"public image parameter held {image!r}"
    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_KIND, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance", "Tags": stamp}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_swallow_missing(lambda i=instance_id: _end_instance(ec2, i), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id shape {instance_id!r}"

    ec2.get_waiter("volume_available").wait(VolumeIds=[source_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    copies = ec2.copy_volumes(
        SourceVolumeId=source_id,
        TagSpecifications=[{"ResourceType": "volume", "Tags": stamp}],
    )["Volumes"]
    assert len(copies) == 1, f"CopyVolumes returned {len(copies)} volumes, expected one"
    copy_id = copies[0]["VolumeId"]
    ctx.on_cleanup(_swallow_missing(lambda v=copy_id: _detach_then_delete(ec2, v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", copy_id), f"copy volume id shape {copy_id!r}"
    assert copy_id != source_id, "the copy carries the source volume's id"

    copy = _await(lambda: _volume(ec2, copy_id), lambda v: v["State"] == "available", "copy available", 900.0)
    assert copy["AvailabilityZone"] == zone, f"copy landed in {copy['AvailabilityZone']!r}, source is in {zone!r}"
    assert copy["Size"] == _SIZE_GIB, f"copy is {copy['Size']!r} GiB, source is {_SIZE_GIB} GiB"
    assert copy["Attachments"] == [], f"a fresh copy already lists attachments {copy['Attachments']!r}"

    _await(lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["State"]["Name"],
           lambda s: s == "running", "instance running", 600.0)
    ec2.attach_volume(VolumeId=copy_id, InstanceId=instance_id, Device=_DEVICE)

    attached = _await(lambda: _volume(ec2, copy_id),
                      lambda v: v["State"] == "in-use" and [a["State"] for a in v["Attachments"]] == ["attached"],
                      "copy attached")
    link = attached["Attachments"][0]
    assert (link["InstanceId"], link["Device"]) == (instance_id, _DEVICE), (
        f"copy attachment names instance/device {(link['InstanceId'] == instance_id, link['Device'])!r}")

    seen = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    mapped = {m["DeviceName"]: m["Ebs"]["VolumeId"] for m in seen["BlockDeviceMappings"]}
    assert mapped.get(_DEVICE) == copy_id, (
        f"instance maps {_DEVICE} to {'the copy' if mapped.get(_DEVICE) == copy_id else mapped.get(_DEVICE)!r}")
    assert source_id not in mapped.values(), "the instance lists the source volume, which was never attached"
    assert _volume(ec2, source_id)["State"] == "available", "the source volume left the available state"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
