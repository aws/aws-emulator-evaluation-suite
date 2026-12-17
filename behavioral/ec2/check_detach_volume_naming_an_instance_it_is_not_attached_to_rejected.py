"""detach-volume-naming-an-instance-it-is-not-attached-to-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detach-volume-naming-an-instance-it-is-not-attached-to-rejected"
GROUP = "ebs-attachments"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_DEVICE = "/dev/sdf"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _until(read, done, what, limit_s=600.0, pause_s=2.0):
    """Re-run ``read`` until ``done`` holds for its answer; raise naming the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {limit_s}s; last read {seen!r}")
        time.sleep(pause_s)


def _labels(kind):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _amazon_linux(ec2):
    """The newest Amazon-owned AL2023 x86_64 image."""
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert imgs, "no Amazon-owned AL2023 x86_64 image is visible in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2, itype):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {itype!r}"
    return zones[0]


def _drop(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_subnet(ec2, subnet_id):
    """Delete the subnet, waiting out interfaces of just-terminated instances."""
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


def _end_instances(ec2, ids):
    ec2.terminate_instances(InstanceIds=ids)
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )


def _drop_volume(ec2, volume_id):
    """Detach the volume if it is still attached, wait for it to be free, then delete it."""
    vols = ec2.describe_volumes(
        Filters=[{"Name": "volume-id", "Values": [volume_id]}]
    )["Volumes"]
    if not vols:
        return
    if vols[0]["State"] == "in-use":
        ec2.detach_volume(VolumeId=volume_id, Force=True)
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    ec2.delete_volume(VolumeId=volume_id)


def _volume(ec2, volume_id):
    return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]


def _mapped_volumes(ec2, instance_id):
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    return {m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", []) if "Ebs" in m}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DetachVolume that names an instance the volume is not attached to is refused with
    InvalidAttachment.NotFound, the real attachment stays attached, and naming its owner detaches it.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-detachwrong-")

    image = _amazon_linux(ec2)
    zone = _zone_for(ec2, _TYPE)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16", TagSpecifications=_labels("vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.61.4.0/24",
        AvailabilityZone=zone,
        TagSpecifications=_labels("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ec2, subnet_id))

    launched = ec2.run_instances(
        ImageId=image,
        InstanceType=_TYPE,
        MinCount=2,
        MaxCount=2,
        SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "instance",
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]},
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
        ],
    )["Instances"]
    pair = sorted(i["InstanceId"] for i in launched)
    ctx.on_cleanup(lambda ids=list(pair): _end_instances(ec2, ids))
    assert len(pair) == 2, f"asked for two instances, RunInstances returned {len(pair)}"
    for iid in pair:
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"instance id {iid!r} is not of the i- form"
    assert pair[0] != pair[1], "RunInstances returned one instance id twice"
    owner, other = pair
    ec2.get_waiter("instance_running").wait(
        InstanceIds=pair, WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3",
        TagSpecifications=_labels("volume"),
    )["VolumeId"]
    ctx.on_cleanup(_drop(lambda: _drop_volume(ec2, volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), (
        f"volume id {volume_id!r} is not of the vol- form"
    )
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    ec2.attach_volume(VolumeId=volume_id, InstanceId=owner, Device=_DEVICE)
    _until(
        lambda: _volume(ec2, volume_id),
        lambda v: v["State"] == "in-use"
        and [(a["InstanceId"], a["State"]) for a in v["Attachments"]] == [(owner, "attached")],
        "the volume attaching to its first instance",
    )

    code, message = _refusal(
        lambda: ec2.detach_volume(VolumeId=volume_id, InstanceId=other)
    )
    assert (code, message) == (
        "InvalidAttachment.NotFound",
        f"The volume '{volume_id}' is not attached to instance '{other}'.",
    ), f"detaching from an instance the volume is not attached to answered {(code, message)!r}"

    after = _volume(ec2, volume_id)
    links = [(a["InstanceId"], a["State"], a["Device"]) for a in after["Attachments"]]
    assert after["State"] == "in-use" and links == [(owner, "attached", _DEVICE)], (
        f"the refused detach changed the attachment: state {after['State']!r}, links {links!r}"
    )
    assert volume_id in _mapped_volumes(ec2, owner), (
        "the owning instance no longer maps the volume after a refused detach"
    )
    assert volume_id not in _mapped_volumes(ec2, other), (
        "the instance the volume was never attached to maps it"
    )

    detached = ec2.detach_volume(VolumeId=volume_id, InstanceId=owner)
    assert (detached["VolumeId"], detached["InstanceId"]) == (volume_id, owner), (
        f"detach from the owner answered for {(detached['VolumeId'], detached['InstanceId'])!r}"
    )
    freed = _until(
        lambda: _volume(ec2, volume_id),
        lambda v: v["State"] == "available",
        "the volume detaching from its owner",
    )
    assert freed["Attachments"] == [], (
        f"an available volume still lists attachments {freed['Attachments']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
