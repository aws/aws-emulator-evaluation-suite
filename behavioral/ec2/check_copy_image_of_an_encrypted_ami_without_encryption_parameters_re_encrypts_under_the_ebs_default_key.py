"""copy-image-of-an-encrypted-ami-without-encryption-parameters-re-encrypts-under-the-ebs-default-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-of-an-encrypted-ami-without-encryption-parameters-re-encrypts-under-the-ebs-default-key"
GROUP = "ami-copy"
SERVICES = ["ec2"]


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 1 s to 2 s; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _image(ec2, image_id: str) -> dict:
    found = ec2.describe_images(ImageIds=[image_id])["Images"]
    return found[0] if found else {}


def _snapshot(ec2, snapshot_id: str) -> dict:
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


def _ebs_snapshots(image: dict) -> list:
    return [m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings", []) if "Ebs" in m]


def _snapshots_tagged(ec2, label: str) -> list:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [label]}]
    )
    return [s["SnapshotId"] for page in pages for s in page["Snapshots"]]


def _snapshot_gone(ec2, snapshot_id: str) -> bool:
    try:
        ec2.describe_snapshots(SnapshotIds=[snapshot_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return True
        raise
    return False


def _deregister(ec2, image_id: str) -> None:
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"):
            raise


def _delete_tagged_snapshots(ec2, label: str) -> None:
    """Delete every snapshot carrying this run's tag and wait until each is gone."""
    for sid in _snapshots_tagged(ec2, label):
        try:
            ec2.delete_snapshot(SnapshotId=sid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise
        _poll(lambda s=sid: _snapshot_gone(ec2, s), bool, f"snapshot {sid} deletion", 120.0)


def _delete_volume(ec2, volume_id: str) -> None:
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    ec2.get_waiter("volume_deleted").wait(VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; registered first, so it runs after every EBS resource is gone."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CopyImage with no Encrypted or KmsKeyId keeps an encrypted AMI's snapshot encrypted, in a new
    snapshot under the region's EBS default KMS key rather than the source snapshot's own key.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-ami-enc-copy-")

    key = kms.create_key(
        Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}]
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda kid=key_id: _retire_key(kms, kid))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        f"key ARN shape: {key_arn!r}"
    )
    # Snapshots registered here first run after the images are deregistered.
    ctx.on_cleanup(lambda: _delete_tagged_snapshots(ec2, label))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available availability zone"

    def tag_on(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    volume_id = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3", Encrypted=True, KmsKeyId=key_arn,
        TagSpecifications=tag_on("volume"),
    )["VolumeId"]
    ctx.on_cleanup(lambda vid=volume_id: _delete_volume(ec2, vid))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id {volume_id!r}"
    ec2.get_waiter("volume_available").wait(VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    source_snap = ec2.create_snapshot(
        VolumeId=volume_id, Description=label, TagSpecifications=tag_on("snapshot")
    )["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", source_snap), f"snapshot id {source_snap!r}"
    done = _poll(lambda: _snapshot(ec2, source_snap), lambda s: s["State"] in ("completed", "error"),
                 "source snapshot completing", 600.0)
    assert done["State"] == "completed", f"source snapshot ended {done['State']!r}"
    assert done["Encrypted"] is True and done.get("KmsKeyId") == key_arn, (
        f"source snapshot Encrypted={done['Encrypted']!r} KmsKeyId matches key: "
        f"{done.get('KmsKeyId') == key_arn}"
    )

    source_image = ec2.register_image(
        Name=label, Architecture="x86_64", VirtualizationType="hvm", RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": source_snap}}],
        TagSpecifications=tag_on("image"),
    )["ImageId"]
    ctx.on_cleanup(lambda iid=source_image: _deregister(ec2, iid))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", source_image), f"image id {source_image!r}"
    _poll(lambda: _image(ec2, source_image).get("State"), lambda s: s in ("available", "failed"),
          "source image available", 300.0)

    copy_image = ec2.copy_image(
        SourceImageId=source_image, SourceRegion=ctx.region, Name=f"{label}-copy",
        TagSpecifications=[*tag_on("image"), *tag_on("snapshot")],
    )["ImageId"]
    ctx.on_cleanup(lambda iid=copy_image: _deregister(ec2, iid))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", copy_image), f"copied image id {copy_image!r}"
    assert copy_image != source_image, "CopyImage returned the source image id"

    copied = _poll(lambda: _image(ec2, copy_image), lambda i: i.get("State") in ("available", "failed"),
                   "copied image reaching a terminal state", 900.0)
    assert copied["State"] == "available", f"copied image ended {copied['State']!r}"
    copy_snaps = _ebs_snapshots(copied)
    assert len(copy_snaps) == 1, f"the copy has {len(copy_snaps)} EBS snapshot mappings"
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", copy_snaps[0]), f"copy snapshot id {copy_snaps[0]!r}"
    assert copy_snaps[0] != source_snap, "the copy maps the source snapshot rather than a new one"
    assert copied["BlockDeviceMappings"][0]["Ebs"].get("Encrypted") is True, (
        f"the copy's mapping reports Encrypted={copied['BlockDeviceMappings'][0]['Ebs'].get('Encrypted')!r}"
    )

    snap = _snapshot(ec2, copy_snaps[0])
    assert snap["Encrypted"] is True, f"the copy's snapshot is Encrypted={snap['Encrypted']!r}"
    default_key = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    default_arn = kms.describe_key(KeyId=default_key)["KeyMetadata"]["Arn"]
    copy_key = snap.get("KmsKeyId")
    assert copy_key == default_arn, (
        "the copy's snapshot is not under the region's EBS default key: "
        f"KmsKeyId present={copy_key is not None!r}, source key={copy_key == key_arn!r}"
    )
    assert copy_key != key_arn, "the copy's snapshot stayed under the source snapshot's key"
    # The source snapshot keeps its own key.
    assert _snapshot(ec2, source_snap).get("KmsKeyId") == key_arn, "the source snapshot changed key"
    assert copy_snaps[0] in _snapshots_tagged(ec2, label), "the copy's snapshot lacks the requested tag"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
