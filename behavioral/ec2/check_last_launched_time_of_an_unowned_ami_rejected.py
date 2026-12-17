"""last-launched-time-of-an-unowned-ami-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-launched-time-of-an-unowned-ami-rejected"
GROUP = "ami-ownership"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _delete_snapshot(ec2, snapshot_id: str) -> None:
    """Delete the snapshot, waiting a bounded while for a just-deregistered image to release it."""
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
        time.sleep(min(2 ** attempt, 15))


def _newest_amazon_al2023(ec2) -> dict:
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )
    images = [img for page in pages for img in page["Images"]]
    assert images, "DescribeImages listed no available Amazon Linux 2023 x86_64 image owned by amazon"
    return max(images, key=lambda img: img["CreationDate"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Only an AMI's owner reads its last-launched time: DescribeImageAttribute refuses it with
    AuthFailure on a public Amazon AMI the caller can describe, while the owner's own AMI answers.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-last-launched-time.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-llt-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "DescribeAvailabilityZones listed no available zone"

    volume_id = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                                  TagSpecifications=_tag_spec("volume", name))["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"CreateVolume returned id {volume_id!r}"
    ctx.on_cleanup(_teardown(lambda vid=volume_id: ec2.delete_volume(VolumeId=vid),
                             "InvalidVolume.NotFound"))
    ec2.get_waiter("volume_available").wait(VolumeIds=[volume_id],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    snapshot_id = ec2.create_snapshot(VolumeId=volume_id, Description=name,
                                      TagSpecifications=_tag_spec("snapshot", name))["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), (
        f"CreateSnapshot returned id {snapshot_id!r}")
    ctx.on_cleanup(lambda sid=snapshot_id: _delete_snapshot(ec2, sid))
    ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snapshot_id],
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    own_id = ec2.register_image(
        Name=name, Architecture="x86_64", VirtualizationType="hvm", EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True}}],
        TagSpecifications=_tag_spec("image", name),
    )["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", own_id), f"RegisterImage returned id {own_id!r}"
    ctx.on_cleanup(_teardown(lambda iid=own_id: ec2.deregister_image(ImageId=iid),
                             "InvalidAMIID.NotFound"))

    own_attr = ec2.describe_image_attribute(ImageId=own_id, Attribute="lastLaunchedTime")
    assert own_attr.get("ImageId") == own_id, (
        f"the owner's lastLaunchedTime read named image {own_attr.get('ImageId')!r}, not its own AMI")
    assert "LastLaunchedTime" in own_attr, (
        f"the owner's read carried no LastLaunchedTime member: {sorted(own_attr)!r}")

    public = _newest_amazon_al2023(ec2)
    public_id = public["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", public_id), f"DescribeImages listed id {public_id!r}"
    assert public.get("OwnerId") != ctx.account, "the Amazon Linux image is owned by this account"
    assert public.get("Public") is True, f"the Amazon Linux image reports Public={public.get('Public')!r}"

    code, message = _refusal(
        lambda: ec2.describe_image_attribute(ImageId=public_id, Attribute="lastLaunchedTime"))
    assert code == "AuthFailure", f"reading lastLaunchedTime of an unowned AMI gave {code!r}: {message!r}"
    assert message == f"Not authorized for image:{public_id}", (
        f"unexpected AuthFailure message {message!r}")

    described = ec2.describe_images(ImageIds=[public_id])["Images"]
    assert [img["ImageId"] for img in described] == [public_id], (
        f"DescribeImages by id returned {[img['ImageId'] for img in described]!r}")

    again = ec2.describe_image_attribute(ImageId=own_id, Attribute="lastLaunchedTime")
    assert again.get("ImageId") == own_id, (
        f"after the refusal the owner's read named image {again.get('ImageId')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
