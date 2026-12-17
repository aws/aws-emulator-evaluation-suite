"""copy-image-encrypted-flag-alone-puts-an-unencrypted-ami-under-the-ebs-default-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-encrypted-flag-alone-puts-an-unencrypted-ami-under-the-ebs-default-key"
GROUP = "ami-encryption"
SERVICES = ["ec2", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _tagged(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)`` holds; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _image(ec2, image_id: str) -> dict:
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    return images[0] if images else {}


def _drop_image(ctx, ec2, image_id: str) -> None:
    """Deregister an image, waiting for it to leave pending only within the cleanup budget,
    then delete the snapshots its copy made."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(0.0, (60.0 if left is None else left) - 20.0)
    image = _image(ec2, image_id)
    while image.get("State") == "pending" and time.monotonic() < deadline:
        time.sleep(2.0)
        image = _image(ec2, image_id)
    snaps = {m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")}
    snaps.update(s["SnapshotId"] for s in ec2.describe_snapshots(
        OwnerIds=["self"],
        Filters=[{"Name": "description", "Values": [f"*{image_id}*"]}])["Snapshots"])
    if image:
        _teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound",
                  "InvalidAMIID.Unavailable")()
    for sid in snaps:
        _teardown(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


def _snapshot(ec2, snapshot_id: str) -> dict:
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CopyImage of an unencrypted AMI with Encrypted true and no KmsKeyId yields a copy whose
    snapshot is encrypted under the key the account's EBS default names, and the source is unchanged.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-amienc-")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(60.0, min(900.0, left - 300.0))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reported no available Availability Zone"

    by_default = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    assert isinstance(by_default, bool), f"GetEbsEncryptionByDefault answered {by_default!r}"
    vol = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                            TagSpecifications=_tagged("volume", label))
    vol_id = vol["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=vol_id: ec2.delete_volume(VolumeId=v),
                             "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol_id), f"CreateVolume answered id {vol_id!r}"
    assert vol["Encrypted"] is by_default, (
        f"a volume created with no encryption parameters reads Encrypted={vol['Encrypted']!r} "
        f"where encryption by default reads {by_default!r}")
    _wait_for(lambda: ec2.describe_volumes(VolumeIds=[vol_id])["Volumes"][0]["State"],
              lambda s: s == "available", "the source volume", budget)

    snap_id = ec2.create_snapshot(VolumeId=vol_id, Description=label,
                                  TagSpecifications=_tagged("snapshot", label))["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"CreateSnapshot answered id {snap_id!r}"
    source_before = _wait_for(lambda: _snapshot(ec2, snap_id), lambda s: s["State"] == "completed",
                              "the source snapshot", budget)

    source_id = ec2.register_image(
        Name=f"{label}-src", Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snap_id, "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("image", label))["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=source_id: ec2.deregister_image(ImageId=i),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", source_id), f"RegisterImage answered id {source_id!r}"
    _wait_for(lambda: _image(ec2, source_id).get("State"), lambda s: s == "available",
              "the source image", budget)

    copy_id = ec2.copy_image(
        Name=f"{label}-copy", SourceImageId=source_id, SourceRegion=ctx.region, Encrypted=True,
        TagSpecifications=_tagged("image", label) + _tagged("snapshot", label))["ImageId"]
    ctx.on_cleanup(lambda i=copy_id: _drop_image(ctx, ec2, i))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", copy_id) and copy_id != source_id, (
        f"CopyImage answered id {copy_id!r} for a source of the same shape")
    copy = _wait_for(lambda: _image(ec2, copy_id), lambda i: i.get("State") == "available",
                     "the copied image", budget)

    copy_snaps = [m["Ebs"] for m in copy["BlockDeviceMappings"] if "Ebs" in m]
    assert len(copy_snaps) == 1, f"the copy maps {len(copy_snaps)} EBS devices, expected 1"
    copy_snap_id = copy_snaps[0]["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", copy_snap_id), (
        f"the copy maps snapshot id {copy_snap_id!r}")
    assert copy_snap_id != snap_id, "the copy reuses the source snapshot instead of a new one"
    assert copy_snaps[0].get("Encrypted") is True, (
        f"the copy's block device mapping reads Encrypted={copy_snaps[0].get('Encrypted')!r}")

    copy_snap = _snapshot(ec2, copy_snap_id)
    assert copy_snap["Encrypted"] is True, (
        f"the copied snapshot reads Encrypted={copy_snap['Encrypted']!r}, expected True")

    kms_arn = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(kms_arn + rf"key/{_UUID}", copy_snap["KmsKeyId"]), (
        f"the copied snapshot names key {copy_snap['KmsKeyId']!r}, expected a full key ARN")
    default_ref = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    assert re.fullmatch(rf"alias/aws/ebs|{kms_arn}(key/{_UUID}|alias/[a-zA-Z0-9/_-]+)",
                        default_ref), (
        f"GetEbsDefaultKmsKeyId answered {default_ref!r}")
    default_key = kms.describe_key(KeyId=default_ref)["KeyMetadata"]
    used_key = kms.describe_key(KeyId=copy_snap["KmsKeyId"])["KeyMetadata"]
    assert re.fullmatch(_UUID, used_key["KeyId"]), f"DescribeKey answered KeyId {used_key['KeyId']!r}"
    assert used_key["Arn"] == copy_snap["KmsKeyId"], (
        f"DescribeKey answered ARN {used_key['Arn']!r} for {copy_snap['KmsKeyId']!r}")
    assert used_key["Arn"] == default_key["Arn"], (
        f"the copy is under key {used_key['KeyId']!r}, but the EBS default resolves to "
        f"{default_key['KeyId']!r}")
    assert (used_key["KeySpec"], used_key["KeyUsage"]) == ("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), (
        f"the copy's key is {used_key['KeySpec']!r}/{used_key['KeyUsage']!r}")

    source_after = _snapshot(ec2, snap_id)
    before = (source_before["Encrypted"], source_before.get("KmsKeyId"))
    after = (source_after["Encrypted"], source_after.get("KmsKeyId"))
    assert source_before["Encrypted"] is by_default and after == before, (
        f"the source snapshot read Encrypted/KmsKeyId {before!r} before the copy and {after!r} after")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
