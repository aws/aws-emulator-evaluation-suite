"""copy-image-kms-key-without-encrypted-flag-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-kms-key-without-encrypted-flag-rejected"
GROUP = "encryption"
SERVICES = ["ec2", "kms"]


def _shaped_id(prefix: str, value) -> str:
    """Assert ``value`` is an EC2 id of the documented ``<prefix>-<hex>`` form and return it."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _shaped_key_arn(ctx, value) -> str:
    """Assert ``value`` is a KMS key ARN in this run's region and account and return it."""
    pattern = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/[0-9a-f-]+"
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"expected a KMS key ARN in this region and account, got {value!r}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _until(ctx, read, what: str, wanted: float):
    """Poll ``read()`` with backoff from 2 s until it returns something truthy; raise on timeout."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    pause = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _snapshot(ec2, snapshot_id: str):
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


def _snapshot_gone(ec2, snapshot_id: str) -> bool:
    try:
        ec2.describe_snapshots(SnapshotIds=[snapshot_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return True
        raise
    return False


def _volume_gone(ec2, volume_id: str) -> bool:
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return True
        raise
    return not vols or vols[0]["State"] == "deleted"


def _image_state(ec2, image_id: str):
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    if not images:
        return None
    return images[0]


def _available(ec2, image_id: str):
    image = _image_state(ec2, image_id)
    if image is None:
        return None
    if image["State"] == "failed":
        raise AssertionError(f"image copy {image_id} failed: {image.get('StateReason')!r}")
    return image if image["State"] == "available" else None


def _tagged_snapshots(ec2, key: str, value: str) -> list:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": f"tag:{key}", "Values": [value]}]
    )
    return [s["SnapshotId"] for page in pages for s in page["Snapshots"]]


def _drop_copy(ctx, ec2, image_id: str, marker: str, copy_tag: str) -> None:
    """Deregister a copied image (pending or not), then delete and await its snapshots."""
    snaps = set(_tagged_snapshots(ec2, marker, copy_tag))
    image = _image_state(ec2, image_id)
    if image is not None and image["State"] != "deregistered":
        for bdm in image.get("BlockDeviceMappings", []):
            if bdm.get("Ebs", {}).get("SnapshotId"):
                snaps.add(bdm["Ebs"]["SnapshotId"])
        _teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
    snaps |= set(_tagged_snapshots(ec2, marker, copy_tag))
    for sid in sorted(snaps):
        _teardown(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()
        _until(ctx, lambda s=sid: _snapshot_gone(ec2, s), f"snapshot {sid} to be deleted", 300)


def _retire_key(ctx, ec2, kms, key_id: str, volumes: list, marker: str, run_tag: str) -> None:
    """Schedule the key's deletion only once every volume and snapshot made with it is gone."""
    for vid in volumes:
        _until(ctx, lambda v=vid: _volume_gone(ec2, v), f"volume {vid} to be gone", 300)
    _until(
        ctx, lambda: not _tagged_snapshots(ec2, marker, run_tag),
        "every snapshot made under the key to be gone", 300,
    )
    _teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"
    )()


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the copy to be refused, but it was accepted: {result!r}")


def _images_named(ec2, name: str) -> list:
    return ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "name", "Values": [name]}]
    )["Images"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage refuses a KmsKeyId given without Encrypted and creates no image; the same
    request with Encrypted set is accepted and puts the copy's snapshot under that key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    run_tag = ctx.unique_name("sim2real-xsvc-amirej-")
    marker = "sim2real"
    copy_marker = "sim2real-copy"

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": marker, "Value": run_tag},
                                                {"Key": "Name", "Value": run_tag}]}]

    key = kms.create_key(
        Description=f"{run_tag} copy key",
        Tags=[{"TagKey": marker, "TagValue": run_tag}],
    )["KeyMetadata"]
    key_arn = _shaped_key_arn(ctx, key["Arn"])
    volumes: list = []
    ctx.on_cleanup(lambda: _retire_key(ctx, ec2, kms, key["KeyId"], volumes, marker, run_tag))

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reported no available availability zone"

    # No Encrypted parameter: the volume takes the account's EBS default encryption state.
    volume_id = _shaped_id("vol", ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3", TagSpecifications=spec("volume"),
    )["VolumeId"])
    volumes.append(volume_id)
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    _until(
        ctx,
        lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"] == "available",
        "the source volume to become available", 300,
    )

    source_snap = _shaped_id("snap", ec2.create_snapshot(
        VolumeId=volume_id, Description=f"{run_tag} source", TagSpecifications=spec("snapshot")
    )["SnapshotId"])
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_snapshot(SnapshotId=source_snap), "InvalidSnapshot.NotFound")
    )

    def completed():
        snap = _snapshot(ec2, source_snap)
        if snap["State"] == "error":
            raise AssertionError(f"source snapshot reached error: {snap.get('StateMessage')!r}")
        return snap if snap["State"] == "completed" else None

    source = _until(ctx, completed, "the source snapshot to complete", 900)

    source_image = _shaped_id("ami", ec2.register_image(
        Name=f"{run_tag}-src", Architecture="x86_64", VirtualizationType="hvm",
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": source_snap, "DeleteOnTermination": True,
                                      "VolumeType": "gp3"}}],
        TagSpecifications=spec("image"),
    )["ImageId"])
    ctx.on_cleanup(
        _teardown(lambda: ec2.deregister_image(ImageId=source_image), "InvalidAMIID.NotFound")
    )

    def copy_specs(copy_tag: str) -> list:
        return [
            {"ResourceType": kind, "Tags": [{"Key": marker, "Value": run_tag},
                                            {"Key": copy_marker, "Value": copy_tag}]}
            for kind in ("image", "snapshot")
        ]

    def copy_snapshot_of(image) -> dict:
        mappings = [b for b in image["BlockDeviceMappings"] if "Ebs" in b]
        assert len(mappings) == 1, f"copy {image['Name']!r} has EBS mappings {mappings!r}"
        sid = _shaped_id("snap", mappings[0]["Ebs"].get("SnapshotId"))
        assert sid != source_snap, f"copy {image['Name']!r} reuses the source snapshot"
        return _snapshot(ec2, sid)

    copy_tag = f"{run_tag}-copy"
    request = {
        "Name": copy_tag, "SourceImageId": source_image, "SourceRegion": ctx.region,
        "KmsKeyId": key_arn, "TagSpecifications": copy_specs(copy_tag),
    }

    def refused_copy():
        # Should AWS accept it, the image exists: register its teardown before failing.
        image_id = ec2.copy_image(**request)["ImageId"]
        ctx.on_cleanup(lambda i=image_id: _drop_copy(ctx, ec2, i, copy_marker, copy_tag))
        return image_id

    got = _refusal(refused_copy)
    assert got == (
        "InvalidParameterDependency",
        "The parameter KmsKeyId requires the parameter Encrypted to be set.",
    ), (
        f"a KmsKeyId without Encrypted gave {got!r}"
    )
    leaked = _images_named(ec2, copy_tag)
    assert leaked == [], f"the refused copy left images {[i['ImageId'] for i in leaked]!r}"

    image_id = ec2.copy_image(Encrypted=True, **request)["ImageId"]
    ctx.on_cleanup(lambda i=image_id: _drop_copy(ctx, ec2, i, copy_marker, copy_tag))
    _shaped_id("ami", image_id)
    image = _until(ctx, lambda: _available(ec2, image_id), "the accepted copy", 1500)
    assert image["Name"] == copy_tag, f"the accepted copy is named {image['Name']!r}"
    keyed = copy_snapshot_of(image)
    assert keyed["Encrypted"] is True, f"accepted copy Encrypted was {keyed['Encrypted']!r}"
    assert keyed.get("KmsKeyId") == key_arn, (
        f"accepted copy key was {keyed.get('KmsKeyId')!r}, expected the key passed {key_arn!r}"
    )
    named = [i["ImageId"] for i in _until(
        ctx, lambda: _images_named(ec2, copy_tag), "the accepted copy to list by name", 120
    )]
    assert named == [image_id], f"images named after the copy were {named!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
