"""copy-image-volume-tag-specification-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-volume-tag-specification-rejected"
GROUP = "ami"
SERVICES = ["ec2"]

_DEVICE = "/dev/xvda"


def _gone_ok(delete, *missing: str):
    """Cleanup wrapper: ``delete()`` may report the resource missing, any other error raises."""

    def call() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused(ctx, ec2, call) -> tuple[str, str]:
    """``(code, message)`` from a copy expected to fail; an accepted copy is removed, then fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda i=answer["ImageId"]: _remove_copy(ec2, i))
    raise AssertionError(f"the request was accepted but should have been refused: {answer!r}")


def _deadline_s(ctx, cap_s: float) -> float:
    """A poll deadline: ``cap_s``, held under the budget the runner has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 120.0))


def _wait_for(ctx, fetch, ready, label: str, cap_s: float):
    """Fetch until ``ready``; back off 2 s to 20 s and raise when the bounded wait ends."""
    stop = time.monotonic() + _deadline_s(ctx, cap_s)
    pause = 2.0
    while True:
        seen = fetch()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {label}; last saw {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _tagset(name: str) -> list[dict]:
    return [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]


def _images_named(ec2, image_name: str) -> list[dict]:
    return ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "name", "Values": [image_name]}]
    )["Images"]


def _copy_state(ec2, image_id: str) -> dict:
    img = ec2.describe_images(ImageIds=[image_id])["Images"][0]
    assert img["State"] != "failed", f"the accepted copy failed: {img.get('StateReason')!r}"
    return img


def _remove_copy(ec2, image_id: str) -> None:
    """Deregister the copy together with the snapshot the copy created."""
    _gone_ok(
        lambda: ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True),
        "InvalidAMIID.NotFound",
    )()


def _remove_snapshot(ec2, snapshot_id: str) -> None:
    """Delete a snapshot, waiting briefly while a just-deregistered AMI still references it."""
    pause = 1.0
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
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CopyImage refuses a TagSpecifications entry for a resource type other than image or snapshot
    and registers no AMI, while the same copy tagging its snapshot is accepted and tags it.
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-amicopyts-")

    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zone, "no available availability zone in the region"

    vol = ec2.create_volume(
        AvailabilityZone=zone[0],
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": _tagset(base)}],
    )["VolumeId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound"))
    _wait_for(
        ctx,
        lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
        lambda st: st == "available",
        "the volume to become available",
        300.0,
    )

    snap = ec2.create_snapshot(
        VolumeId=vol,
        Description=base,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _tagset(base)}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _remove_snapshot(ec2, snap))
    _wait_for(
        ctx,
        lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
        lambda st: st == "completed",
        "the snapshot to complete",
        900.0,
    )

    source = ec2.register_image(
        Name=f"{base}-origin",
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName=_DEVICE,
        BlockDeviceMappings=[{
            "DeviceName": _DEVICE,
            "Ebs": {"SnapshotId": snap, "DeleteOnTermination": True, "VolumeType": "gp3"},
        }],
        TagSpecifications=[{"ResourceType": "image", "Tags": _tagset(base)}],
    )["ImageId"]
    ctx.on_cleanup(
        _gone_ok(lambda: ec2.deregister_image(ImageId=source), "InvalidAMIID.NotFound")
    )

    refused_name = f"{base}-voltag"
    got = _refused(
        ctx,
        ec2,
        lambda: ec2.copy_image(
            SourceImageId=source,
            SourceRegion=ctx.region,
            Name=refused_name,
            TagSpecifications=[{"ResourceType": "volume", "Tags": _tagset(base)}],
        )
    )
    assert got == (
        "InvalidParameterValue",
        "'volume' is not a valid taggable resource type for this operation.",
    ), (
        f"CopyImage tagging a volume resource type gave {got!r}"
    )
    stray = _images_named(ec2, refused_name)
    assert stray == [], f"the refused copy registered {len(stray)} AMI(s) under its name"

    accepted_name = f"{base}-snaptag"
    copy_id = ec2.copy_image(
        SourceImageId=source,
        SourceRegion=ctx.region,
        Name=accepted_name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _tagset(base)}],
    )["ImageId"]
    ctx.on_cleanup(lambda: _remove_copy(ec2, copy_id))

    done = _wait_for(
        ctx,
        lambda: _copy_state(ec2, copy_id),
        lambda img: img["State"] == "available",
        "the accepted copy to become available",
        1500.0,
    )
    assert done["Name"] == accepted_name, (
        f"the accepted copy is named {done['Name']!r}, expected {accepted_name!r}"
    )
    copied = [
        m["Ebs"]["SnapshotId"] for m in done["BlockDeviceMappings"] if "Ebs" in m
    ]
    assert len(copied) == 1 and copied[0] != snap, (
        f"the copy should root on one new snapshot; got {len(copied)}, reuses source={snap in copied}"
    )
    want = {"Name": base, "sim2real": CHECK}
    snap_tags = _wait_for(
        ctx,
        lambda: {
            t["Key"]: t["Value"]
            for t in ec2.describe_snapshots(SnapshotIds=copied)["Snapshots"][0].get("Tags", [])
        },
        lambda seen: seen == want,
        "the requested tags on the copy's snapshot",
        60.0,
    )
    assert snap_tags == want, (
        f"the copy's snapshot carries tags {snap_tags!r}, expected the requested Name and sim2real"
    )
    found = [i["ImageId"] for i in _images_named(ec2, accepted_name)]
    assert found == [copy_id], f"listing by name found {len(found)} AMI(s), expected the one copy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
