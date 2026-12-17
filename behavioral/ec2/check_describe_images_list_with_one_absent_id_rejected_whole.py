"""describe-images-list-with-one-absent-id-rejected-whole."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-list-with-one-absent-id-rejected-whole"
GROUP = "ami"
SERVICES = ["ec2"]

# A well-formed image id that no account has registered.
_ABSENT = "ami-0fedcba9876543210"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _settle(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _tagged(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _drop_volume(ec2, volume_id: str) -> None:
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise


def _drop_snapshot(ec2, snapshot_id: str) -> None:
    """Delete the snapshot, waiting out the short in-use window after the image is deregistered."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drop_image(ec2, image_id: str) -> None:
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeImages naming an image that exists beside one that does not is refused as a whole
    with InvalidAMIID.NotFound, while the same ids as an image-id filter return the existing one.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImages.html
    """
    ec2 = ctx.client("ec2")
    zone = ctx.network().availability_zones[0]

    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", TagSpecifications=_tagged("volume")
    )["VolumeId"]
    ctx.on_cleanup(lambda: _drop_volume(ec2, volume_id))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), "CreateVolume returned a VolumeId not shaped vol-<hex>"
    _settle(
        lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
        lambda s: s == "available", 180, "volume available",
    )

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, Description="sim2real image root", TagSpecifications=_tagged("snapshot")
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _drop_snapshot(ec2, snapshot_id))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), (
        "CreateSnapshot returned a SnapshotId not shaped snap-<hex>"
    )
    _settle(
        lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
        lambda s: s in ("completed", "error"), 600, "snapshot terminal state",
    )

    image_id = ec2.register_image(
        Name=ctx.unique_name("sim2real-absent-mix-"),
        Architecture="x86_64",
        VirtualizationType="hvm",
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot_id}}],
        TagSpecifications=_tagged("image"),
    )["ImageId"]
    ctx.on_cleanup(lambda: _drop_image(ec2, image_id))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id) and image_id != _ABSENT, (
        "RegisterImage returned an ImageId not shaped ami-<hex> or equal to the absent id"
    )

    alone = _settle(
        lambda: ec2.describe_images(ImageIds=[image_id])["Images"],
        lambda imgs: len(imgs) == 1 and imgs[0]["State"] in ("available", "failed"),
        300, "image terminal state",
    )
    assert alone[0]["State"] == "available", f"the registered image settled in {alone[0]['State']!r}"
    assert alone[0]["ImageId"] == image_id, "DescribeImages of the image returned a different image"

    got = _refusal(lambda: ec2.describe_images(ImageIds=[image_id, _ABSENT]))
    expected = ("InvalidAMIID.NotFound", f"The image id '[{_ABSENT}]' does not exist")
    assert got == expected, f"a list holding one absent id answered {got!r}, expected {expected!r}"

    filtered = ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "image-id", "Values": [image_id, _ABSENT]}]
    )
    found = sorted(img["ImageId"] for img in filtered["Images"])
    assert found == [image_id], (
        f"the image-id filter over both ids matched {len(found)} image(s), expected only the registered one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
