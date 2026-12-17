"""copy-image-key-without-encrypted-flag-is-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-key-without-encrypted-flag-is-rejected"
GROUP = "ami-copy"
SERVICES = ["ec2"]


def _tagged(kinds, name: str) -> list:
    return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": name}]} for k in kinds]


def _refusal(fn):
    """(code, message) of the refusal; a call that goes through fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the copy was expected to be refused but returned {result!r}")


def _named(ec2, image_name: str) -> list:
    """Ids of this account's images carrying ``image_name``."""
    return [i["ImageId"] for i in ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "name", "Values": [image_name]}])["Images"]]


def _undo(fn, *gone: str):
    """Run a delete; only the resource's own not-found codes count as already done."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _shaped(value, pattern: str, what: str):
    """Return ``value`` once it matches the id shape AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not match {pattern}"
    )
    return value


def _key_arn_shape(ctx) -> str:
    return rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"


def _wait(read, done, what: str, cap_s: float):
    """Poll ``read`` until ``done``; reads first, backs off from 2 s to 15 s."""
    deadline = time.monotonic() + cap_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _cap(ctx, wanted: float, margin: float = 120.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _image(ec2, image_id: str):
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    return images[0] if images else None


def _tagged_left(ec2, name: str) -> list:
    """Ids of this check's snapshots and volumes that still exist."""
    flt = [{"Name": "tag:sim2real", "Values": [name]}]
    snaps = [s["SnapshotId"] for p in ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=flt) for s in p["Snapshots"]]
    vols = [v["VolumeId"] for p in ec2.get_paginator("describe_volumes").paginate(Filters=flt)
            for v in p["Volumes"]]
    return snaps + vols


def _retire_key(ec2, kms, key_id: str, name: str) -> None:
    """Schedule the key's deletion only once nothing encrypted with it is left."""
    _wait(lambda: _tagged_left(ec2, name), lambda ids: not ids,
          "every snapshot and volume of the check being gone", 300)
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if not (code == "KMSInvalidStateException" and state == "PendingDeletion"):
            raise


def _drop_copy(ec2, image_id: str) -> None:
    """Deregister the copy once it has left pending, then delete the snapshots it made."""
    image = _wait(lambda: _image(ec2, image_id),
                  lambda i: i is None or i["State"] != "pending",
                  "the copied image leaving pending", 900)
    if image is None:
        return
    snaps = [m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")]
    _undo(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
    for sid in snaps:
        _undo(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


def _drop_volume(ec2, volume_id: str) -> None:
    _undo(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")()
    ec2.get_waiter("volume_deleted").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage naming a KMS key without setting Encrypted is refused and makes no image; the same
    request with Encrypted set is accepted and its copy is encrypted under that key.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-amikey-")

    key = kms.create_key(
        Description=f"{name} copy refusal key", Tags=[{"TagKey": "sim2real", "TagValue": name}]
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: _retire_key(ec2, kms, key["KeyId"], name))
    _shaped(key["Arn"], _key_arn_shape(ctx), "the new key's ARN")

    zone = min(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3",
        TagSpecifications=_tagged(["volume"], name),
    )["VolumeId"]
    ctx.on_cleanup(lambda: _drop_volume(ec2, volume_id))
    _shaped(volume_id, r"vol-[0-9a-f]{8,17}", "the new volume id")
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    snap_id = ec2.create_snapshot(
        VolumeId=volume_id, TagSpecifications=_tagged(["snapshot"], name)
    )["SnapshotId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_snapshot(SnapshotId=snap_id),
                         "InvalidSnapshot.NotFound"))
    _shaped(snap_id, r"snap-[0-9a-f]{8,17}", "the new snapshot id")
    snap_state = _wait(
        lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
        lambda s: s != "pending", "the snapshot leaving pending", _cap(ctx, 600))
    assert snap_state == "completed", f"the snapshot ended {snap_state!r}"

    image_id = ec2.register_image(
        Name=f"{name}-base", Architecture="x86_64", VirtualizationType="hvm",
        RootDeviceName="/dev/sda1",
        BlockDeviceMappings=[{"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=_tagged(["image"], name),
    )["ImageId"]
    ctx.on_cleanup(_undo(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    _shaped(image_id, r"ami-[0-9a-f]{8,17}", "the registered image id")

    copy_name = f"{name}-copy"
    request = {"SourceImageId": image_id, "SourceRegion": ctx.region, "Name": copy_name,
               "KmsKeyId": key["Arn"], "TagSpecifications": _tagged(["image", "snapshot"], name)}
    code, message = _refusal(lambda: ec2.copy_image(**request))
    assert (code, message) == (
        "InvalidParameterDependency",
        "The parameter KmsKeyId requires the parameter Encrypted to be set.",
    ), (
        f"CopyImage with a key and no Encrypted flag was refused with {code!r}: {message!r}"
    )
    assert _named(ec2, copy_name) == [], "the refused copy still registered an image"

    copy_id = ec2.copy_image(Encrypted=True, **request)["ImageId"]
    ctx.on_cleanup(lambda: _drop_copy(ec2, copy_id))
    _shaped(copy_id, r"ami-[0-9a-f]{8,17}", "the copied image id")
    copied = _wait(lambda: _image(ec2, copy_id), lambda i: i is not None and i["State"] != "pending",
                   "the accepted copy leaving pending", _cap(ctx, 1200))
    assert copied["State"] == "available", f"the accepted copy ended {copied['State']!r}"
    assert _named(ec2, copy_name) == [copy_id], "the copy's name does not select exactly the copy"
    copy_snaps = [m["Ebs"]["SnapshotId"] for m in copied["BlockDeviceMappings"] if "Ebs" in m]
    assert len(copy_snaps) == 1, f"the copy maps {len(copy_snaps)} snapshots, expected 1"
    _shaped(copy_snaps[0], r"snap-[0-9a-f]{8,17}", "the copy's snapshot id")
    snap = ec2.describe_snapshots(SnapshotIds=copy_snaps)["Snapshots"][0]
    assert snap["Encrypted"] is True and snap.get("KmsKeyId") == key["Arn"], (
        f"the accepted copy's snapshot reads Encrypted={snap['Encrypted']!r} under "
        f"{'the named key' if snap.get('KmsKeyId') == key['Arn'] else 'another or no key'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
