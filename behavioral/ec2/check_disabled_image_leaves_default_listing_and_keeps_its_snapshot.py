"""disabled-image-leaves-default-listing-and-keeps-its-snapshot."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-image-leaves-default-listing-and-keeps-its-snapshot"
GROUP = "image-lifecycle"
SERVICES = ["ec2"]


def _labels(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}


def _absent_ok(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _drop_snapshot(ec2, snapshot_id: str) -> None:
    """Delete the snapshot once the deregistered AMI no longer holds it."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _until(read, done, what: str):
    """Poll ``read`` until ``done`` holds for its answer; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + 120
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _owned(ec2, name: str, **extra) -> dict[str, str]:
    """ImageId -> State for the caller's own images with this name."""
    out: dict[str, str] = {}
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["self"], Filters=[{"Name": "name", "Values": [name]}], **extra
    )
    for page in pages:
        out.update({i["ImageId"]: i["State"] for i in page["Images"]})
    return out


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A disabled AMI drops out of its owner's default listing but not an IncludeDisabled one,
    keeps its snapshot (which cannot be deleted), and EnableImage returns it to available.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/disable-an-ami.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-disable-ami")
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]

    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", TagSpecifications=[_labels("volume", name)]
    )["VolumeId"]
    ctx.on_cleanup(_absent_ok(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"CreateVolume returned VolumeId {volume_id!r}"
    ec2.get_waiter("volume_available").wait(VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    snapshot_id = ec2.create_snapshot(VolumeId=volume_id, TagSpecifications=[_labels("snapshot", name)])["SnapshotId"]
    ctx.on_cleanup(lambda: _drop_snapshot(ec2, snapshot_id))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"CreateSnapshot returned SnapshotId {snapshot_id!r}"
    ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snapshot_id], WaiterConfig={"Delay": 2, "MaxAttempts": 450})

    image_id = ec2.register_image(
        Name=name,
        Architecture="x86_64",
        VirtualizationType="hvm",
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot_id}}],
        TagSpecifications=[_labels("image", name)],
    )["ImageId"]
    ctx.on_cleanup(_absent_ok(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned ImageId {image_id!r}"
    ec2.get_waiter("image_available").wait(ImageIds=[image_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    _until(lambda: _owned(ec2, name), lambda v: v == {image_id: "available"}, "the available AMI listed by default")

    assert ec2.disable_image(ImageId=image_id)["Return"] is True, "DisableImage did not return true"
    _until(lambda: _owned(ec2, name, IncludeDisabled=True), lambda v: v == {image_id: "disabled"},
           "the AMI listed as disabled with IncludeDisabled")
    hidden = _until(lambda: _owned(ec2, name), lambda v: image_id not in v, "the disabled AMI leaving the default listing")
    assert hidden == {}, f"the default listing by this name holds {len(hidden)} other image(s)"

    got = _refused(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id))
    expected = (
        "InvalidSnapshot.InUse",
        f"The snapshot {snapshot_id} is currently in use by {image_id}, including some disabled AMIs.",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"
    kept = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"]
    assert [s["State"] for s in kept] == ["completed"], f"the disabled AMI's snapshot reads {kept!r}"

    assert ec2.enable_image(ImageId=image_id)["Return"] is True, "EnableImage did not return true"
    _until(lambda: _owned(ec2, name), lambda v: v == {image_id: "available"}, "the re-enabled AMI listed by default")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
