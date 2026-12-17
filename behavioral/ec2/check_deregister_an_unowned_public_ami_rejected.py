"""deregister-an-unowned-public-ami-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregister-an-unowned-public-ami-rejected"
GROUP = "ami-ownership"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The ``(code, message)`` pair of the refusal ``fn()`` raises; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _drop_snapshot(ec2, snapshot_id: str) -> None:
    """Delete a snapshot, backing off while a deregistered image still holds it."""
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


def _public_amazon_image(ec2) -> dict:
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-minimal-2023.*-x86_64"]},
                 {"Name": "is-public", "Values": ["true"]}],
    )
    found = [img for page in pages for img in page["Images"] if img.get("State") == "available"]
    assert found, "no available public Amazon Linux 2023 minimal x86_64 image is listed"
    return max(found, key=lambda img: img["CreationDate"])


def _visible_ids(ec2, image_id: str) -> list[str]:
    """Ids DescribeImages returns for ``image_id``; a deregistered id may answer not-found."""
    try:
        return [img["ImageId"] for img in ec2.describe_images(ImageIds=[image_id])["Images"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidAMIID.NotFound":
            return []
        raise


def _own_image_ids(ec2) -> set[str]:
    pages = ec2.get_paginator("describe_images").paginate(Owners=["self"])
    return {img["ImageId"] for page in pages for img in page["Images"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeregisterImage is refused on a public AMI another account owns, which stays available, while
    the caller's own AMI deregisters and disappears from DescribeImages.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/deregister-ami.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dreg-")

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "no availability zone is in the available state"

    vol = ec2.create_volume(AvailabilityZone=zone[0], Size=1, VolumeType="gp3",
                            TagSpecifications=_tagged("volume", label))["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"CreateVolume answered volume id {vol!r}"
    ctx.on_cleanup(_teardown(lambda v=vol: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound"))
    ec2.get_waiter("volume_available").wait(VolumeIds=[vol],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    snap = ec2.create_snapshot(VolumeId=vol, Description=label,
                               TagSpecifications=_tagged("snapshot", label))["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"CreateSnapshot answered snapshot id {snap!r}"
    ctx.on_cleanup(lambda s=snap: _drop_snapshot(ec2, s))
    ec2.get_waiter("snapshot_completed").wait(SnapshotIds=[snap],
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    mine = ec2.register_image(
        Name=label, Architecture="x86_64", VirtualizationType="hvm", RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap}}],
        TagSpecifications=_tagged("image", label),
    )["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", mine), f"RegisterImage answered image id {mine!r}"
    ctx.on_cleanup(_teardown(lambda i=mine: ec2.deregister_image(ImageId=i),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))

    theirs = _public_amazon_image(ec2)
    theirs_id = theirs["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", theirs_id), (
        f"DescribeImages listed the public image as {theirs_id!r}")
    assert theirs["OwnerId"] != ctx.account, "the public Amazon image reports this account as owner"

    code, message = _refused(lambda: ec2.deregister_image(ImageId=theirs_id))
    assert code == "AuthFailure", f"deregistering an unowned public AMI gave {code!r}: {message!r}"
    assert message == f"Not authorized for image:{theirs_id}", (
        f"unexpected AuthFailure message {message!r}")

    after = ec2.describe_images(ImageIds=[theirs_id])["Images"]
    assert [(img["ImageId"], img["State"]) for img in after] == [(theirs_id, "available")], (
        f"after the refused deregister the public AMI reads {[(i['ImageId'], i['State']) for i in after]!r}")

    ec2.get_waiter("image_available").wait(ImageIds=[mine],
                                           WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    before = ec2.describe_images(ImageIds=[mine])["Images"]
    assert [(img["ImageId"], img["State"]) for img in before] == [(mine, "available")], (
        f"before its deregister the own AMI reads {[(i['ImageId'], i['State']) for i in before]!r}")
    assert mine in _own_image_ids(ec2), "the caller's own AMI is missing from DescribeImages Owners=self"

    ec2.deregister_image(ImageId=mine)
    deadline = time.monotonic() + 120
    while (seen := _visible_ids(ec2, mine)):
        assert time.monotonic() < deadline, f"the deregistered own AMI is still listed: {seen!r}"
        time.sleep(2)
    assert mine not in _own_image_ids(ec2), "the deregistered AMI is still listed among the caller's own images"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
