"""describe-images-platform-windows-filter-keeps-only-windows-images."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-platform-windows-filter-keeps-only-windows-images"
GROUP = "image-filters"
SERVICES = ["ec2"]

_WINDOWS = {"Name": "platform", "Values": ["windows"]}


def _tagspec(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}


def _unless_missing(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _delete_snapshot(ec2, snapshot_id: str) -> None:
    """Delete the snapshot, waiting out the short spell it stays in use after its AMI is deregistered."""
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


def _own_linux_image(ctx, ec2, name: str) -> str:
    """Register an EBS-backed Linux AMI from a snapshot of a fresh 1 GiB volume."""
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]
    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", TagSpecifications=[_tagspec("volume", name)]
    )["VolumeId"]
    ctx.on_cleanup(_unless_missing(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"CreateVolume returned VolumeId {volume_id!r}"
    ec2.get_waiter("volume_available").wait(VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, TagSpecifications=[_tagspec("snapshot", name)]
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _delete_snapshot(ec2, snapshot_id))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"CreateSnapshot returned SnapshotId {snapshot_id!r}"
    ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snapshot_id], WaiterConfig={"Delay": 2, "MaxAttempts": 450})

    image_id = ec2.register_image(
        Name=name,
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True}}],
        TagSpecifications=[_tagspec("image", name)],
    )["ImageId"]
    ctx.on_cleanup(_unless_missing(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned ImageId {image_id!r}"
    ec2.get_waiter("image_available").wait(ImageIds=[image_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return image_id


def _ids(ec2, **query) -> list[str]:
    images: list[str] = []
    for page in ec2.get_paginator("describe_images").paginate(**query):
        images.extend(i["ImageId"] for i in page["Images"])
    return sorted(images)


def _settled(read, want: list[str]) -> list[str]:
    """Poll ``read`` until it returns ``want``; the last answer is returned either way."""
    deadline = time.monotonic() + 60
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The DescribeImages platform filter with value windows keeps Windows AMIs and drops a
    Linux AMI the caller owns, both among named image ids and in the caller's own listing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImages.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-platform-ami")
    own = _own_linux_image(ctx, ec2, name)

    windows_images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["Windows_Server-2022-English-Full-Base-*"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert windows_images, "no available Amazon-owned Windows Server 2022 base image was described"
    windows = max(windows_images, key=lambda i: i["CreationDate"])
    assert windows.get("Platform") == "windows", f"a Windows Server image reports Platform {windows.get('Platform')!r}"

    both = sorted([own, windows["ImageId"]])
    unfiltered = ec2.describe_images(ImageIds=both)["Images"]
    platforms = {i["ImageId"]: (i.get("Platform"), i.get("PlatformDetails")) for i in unfiltered}
    assert platforms.get(own) == (None, "Linux/UNIX"), (
        f"the registered Linux image reports (Platform, PlatformDetails) {platforms.get(own)!r}"
    )
    assert sorted(platforms) == both, f"naming both images described {sorted(platforms)!r}"

    filtered = _ids(ec2, ImageIds=both, Filters=[_WINDOWS])
    assert filtered == [windows["ImageId"]], (
        f"platform=windows over one Windows and one Linux image kept {len(filtered)} image(s), "
        f"Linux kept: {own in filtered}"
    )

    by_name = {"Name": "name", "Values": [name]}
    listed = _settled(lambda: _ids(ec2, Owners=["self"], Filters=[by_name]), [own])
    assert listed == [own], f"the caller's own listing by name returned {len(listed)} image(s), expected 1"
    linux = _ids(ec2, Owners=["self"], Filters=[by_name, {"Name": "platform-details", "Values": ["Linux/UNIX"]}])
    assert linux == [own], f"platform-details=Linux/UNIX kept {len(linux)} of the caller's own Linux images, expected 1"
    kept = _ids(ec2, Owners=["self"], Filters=[by_name, _WINDOWS])
    assert kept == [], f"platform=windows kept {len(kept)} of the caller's own Linux images"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
