"""copy-image-tag-specifications-split-between-image-and-every-snapshot."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-tag-specifications-split-between-image-and-every-snapshot"
GROUP = "ami-copy"
SERVICES = ["ec2"]

_ROOT_DEVICE = "/dev/xvda"
_DATA_DEVICE = "/dev/xvdb"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the given not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_list(mapping: dict) -> list[dict]:
    return [{"Key": k, "Value": v} for k, v in mapping.items()]


def _tags_of(resource: dict) -> dict:
    return {t["Key"]: t["Value"] for t in resource.get("Tags") or []}


def _until(ctx, read, done, what: str, cap: float):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise on timeout."""
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 120.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _describe_image(ec2, image_id: str) -> dict:
    try:
        images = ec2.describe_images(ImageIds=[image_id])["Images"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidAMIID.NotFound":
            return {}
        raise
    return images[0] if images else {}


def _copy_state(ec2, image_id: str) -> dict:
    image = _describe_image(ec2, image_id)
    if image.get("State") == "failed":
        raise AssertionError(f"the copied image failed with {image.get('StateReason')!r}")
    return image


def _snapshots(ec2, snapshot_ids: list[str]) -> dict:
    found = ec2.describe_snapshots(SnapshotIds=snapshot_ids)["Snapshots"]
    return {s["SnapshotId"]: s for s in found}


def _remove_snapshot(ec2, snapshot_id: str) -> None:
    """Delete a snapshot, waiting out an image deregistered moments ago that still holds it."""
    pause = 2.0
    for attempt in range(1, 9):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_copy(ec2, ctx, image_id: str) -> None:
    """Wait out a copy still in progress, deregister it and delete every snapshot it made."""
    image = _until(ctx, lambda: _describe_image(ec2, image_id),
                   lambda i: i.get("State") != "pending", "copy left pending", 1200.0)
    if not image:
        return
    snaps = [m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings") or []
             if (m.get("Ebs") or {}).get("SnapshotId")]
    ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)
    for snap in snaps:
        _remove_snapshot(ec2, snap)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CopyImage applies its image TagSpecification only to the new AMI and its snapshot
    TagSpecification to every new snapshot of a two-volume image, leaving the source untouched.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CopyImage.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-amisplit-")
    base = {"sim2real": CHECK, "Name": name}
    source_tags = {**base, "layer": "source"}
    image_tags = {**base, "layer": "copied-image"}
    snapshot_tags = {**base, "layer": "copied-snapshot"}

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    assert zones, "this Region lists no available availability zone"

    # One volume per device: a volume accepts only one snapshot request at a time.
    volumes = []
    for _device in (_ROOT_DEVICE, _DATA_DEVICE):
        vol = ec2.create_volume(
            AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
            TagSpecifications=[{"ResourceType": "volume", "Tags": _tag_list(source_tags)}],
        )["VolumeId"]
        ctx.on_cleanup(_teardown(lambda v=vol: ec2.delete_volume(VolumeId=v),
                                 "InvalidVolume.NotFound"))
        volumes.append(vol)
    _until(ctx, lambda: [v["State"] for v in ec2.describe_volumes(VolumeIds=volumes)["Volumes"]],
           lambda states: states == ["available", "available"], "volumes available", 300.0)

    source_snaps = []
    for device, vol in zip((_ROOT_DEVICE, _DATA_DEVICE), volumes):
        snap = ec2.create_snapshot(
            VolumeId=vol, Description=f"{name} {device}",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": _tag_list(source_tags)}],
        )["SnapshotId"]
        ctx.on_cleanup(lambda s=snap: _remove_snapshot(ec2, s))
        source_snaps.append(snap)
    _until(ctx, lambda: _snapshots(ec2, source_snaps),
           lambda m: len(m) == 2 and all(s["State"] == "completed" for s in m.values()),
           "source snapshots completed", 900.0)

    source_id = ec2.register_image(
        Name=f"{name}-source",
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName=_ROOT_DEVICE,
        BlockDeviceMappings=[
            {"DeviceName": dev, "Ebs": {"SnapshotId": snap, "VolumeType": "gp3",
                                        "DeleteOnTermination": True}}
            for dev, snap in zip((_ROOT_DEVICE, _DATA_DEVICE), source_snaps)
        ],
        TagSpecifications=[{"ResourceType": "image", "Tags": _tag_list(source_tags)}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source_id),
                             "InvalidAMIID.NotFound"))

    copy_id = ec2.copy_image(
        SourceImageId=source_id,
        SourceRegion=ctx.region,
        Name=f"{name}-copy",
        TagSpecifications=[
            {"ResourceType": "image", "Tags": _tag_list(image_tags)},
            {"ResourceType": "snapshot", "Tags": _tag_list(snapshot_tags)},
        ],
    )["ImageId"]
    ctx.on_cleanup(lambda: _remove_copy(ec2, ctx, copy_id))
    assert copy_id != source_id, "CopyImage returned the source image id"

    copy = _until(ctx, lambda: _copy_state(ec2, copy_id),
                  lambda i: i.get("State") == "available", "copied image available", 1500.0)
    assert _tags_of(copy) == image_tags, (
        f"the copied image carries tags {_tags_of(copy)!r}, expected only the image set"
    )

    by_device = {m["DeviceName"]: (m.get("Ebs") or {}).get("SnapshotId")
                 for m in copy.get("BlockDeviceMappings") or []}
    assert sorted(by_device) == [_ROOT_DEVICE, _DATA_DEVICE], (
        f"the copy maps devices {sorted(by_device)!r}, expected the source's two"
    )
    new_snaps = sorted(s for s in by_device.values() if s)
    assert len(new_snaps) == 2 and not set(new_snaps) & set(source_snaps), (
        f"the copy should own two new snapshots; got {len(new_snaps)}, "
        f"{len(set(new_snaps) & set(source_snaps))} shared with the source"
    )

    copied = _until(ctx, lambda: _snapshots(ec2, new_snaps),
                    lambda m: len(m) == 2 and all(_tags_of(s) == snapshot_tags for s in m.values()),
                    "snapshot tags on both copied snapshots", 120.0)
    assert {sid: _tags_of(s) for sid, s in copied.items()} == {
        sid: snapshot_tags for sid in new_snaps
    }, "the copied snapshots do not each carry exactly the snapshot tag set"

    originals = _snapshots(ec2, source_snaps)
    drifted = sorted(sid for sid, s in originals.items() if _tags_of(s) != source_tags)
    assert drifted == [], f"{len(drifted)} source snapshot(s) had their tags changed by the copy"
    source = _describe_image(ec2, source_id)
    assert _tags_of(source) == source_tags, (
        f"the source image's tags changed to {_tags_of(source)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
