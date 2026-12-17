"""copy-image-kms-key-without-the-encrypted-flag-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-kms-key-without-the-encrypted-flag-rejected"
GROUP = "ami-encryption"
SERVICES = ["ec2", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_HEX_ID = r"-(?:[0-9a-f]{8}|[0-9a-f]{17})"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it matches ``pattern`` whole; raises naming ``what`` otherwise."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form")
    return value


def _labels(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                          {"Key": "Name", "Value": name}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raises naming ``what`` when the budget runs out."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {cap:.0f}s")
        time.sleep(2)


def _customer_key(ctx, kms) -> dict:
    meta = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-copyami-"),
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    _shaped(meta.get("KeyId"), _UUID, "the new key's KeyId")
    _shaped(meta.get("Arn"),
            rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/"
            + re.escape(meta["KeyId"]), "the new key's ARN")
    return meta


def _drop_volume(ec2, volume_id: str) -> None:
    ec2.delete_volume(VolumeId=volume_id)
    ec2.get_waiter("volume_deleted").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _find_image(ec2, image_id: str) -> dict | None:
    found = ec2.describe_images(ImageIds=[image_id])["Images"]
    return found[0] if found else None


def _drop_copy(ctx, ec2, image_id: str) -> None:
    """Let a pending copy finish, deregister it, then delete the snapshots it was built on."""
    image = _until(ctx, lambda: _find_image(ec2, image_id),
                   lambda i: i is None or i["State"] != "pending", "a copy being removed", 1200)
    if image is None:
        return
    held = [m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings", [])
            if m.get("Ebs", {}).get("SnapshotId")]
    ec2.deregister_image(ImageId=image_id)
    for sid in held:
        _teardown(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


def _encrypted_ami(ctx, ec2, key_arn: str) -> str:
    """Register an AMI over a snapshot of a 1 GiB volume encrypted under ``key_arn``."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reported no available availability zone"
    vol_name = ctx.unique_name("sim2real-xsvc-copyami-vol-")
    vol = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3", Encrypted=True, KmsKeyId=key_arn,
        TagSpecifications=[_labels("volume", vol_name)])["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=vol: _drop_volume(ec2, v), "InvalidVolume.NotFound"))
    _shaped(vol, "vol" + _HEX_ID, "the new volume's id")
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[vol], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    snap_name = ctx.unique_name("sim2real-xsvc-copyami-snap-")
    snap = ec2.create_snapshot(VolumeId=vol, Description=snap_name,
                               TagSpecifications=[_labels("snapshot", snap_name)])["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    _shaped(snap, "snap" + _HEX_ID, "the new snapshot's id")
    _until(ctx, lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
           lambda s: s == "completed", "the source snapshot", 900)

    ami_name = ctx.unique_name("sim2real-xsvc-copyami-src-")
    ami = ec2.register_image(
        Name=ami_name, Architecture="x86_64", VirtualizationType="hvm", EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snap, "DeleteOnTermination": True}}],
        TagSpecifications=[_labels("image", ami_name)])["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=ami: ec2.deregister_image(ImageId=i),
                             "InvalidAMIID.NotFound"))
    _shaped(ami, "ami" + _HEX_ID, "the registered image's id")
    return ami


def _copy(ctx, ec2, source: str, label: str, **encryption) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-copyami-{label}-")
    image_id = ec2.copy_image(
        Name=name, SourceImageId=source, SourceRegion=ctx.region,
        TagSpecifications=[_labels("image", name), _labels("snapshot", name)], **encryption,
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=image_id: _drop_copy(ctx, ec2, i),
                             "InvalidAMIID.NotFound"))
    _shaped(image_id, "ami" + _HEX_ID, f"the {label} copy's image id")
    return image_id


def _snapshot_of(ctx, ec2, image_id: str, label: str) -> dict:
    image = _until(ctx, lambda: _find_image(ec2, image_id),
                   lambda i: i is not None and i["State"] == "available",
                   f"the {label} image", 1200)
    held = [m["Ebs"]["SnapshotId"] for m in image["BlockDeviceMappings"]
            if m.get("Ebs", {}).get("SnapshotId")]
    assert len(held) == 1, f"the {label} image maps {len(held)} snapshots, expected 1"
    _shaped(held[0], "snap" + _HEX_ID, f"the {label} image's snapshot id")
    snap = ec2.describe_snapshots(SnapshotIds=held)["Snapshots"][0]
    assert snap.get("SnapshotId") == held[0], f"the {label} snapshot read back under another id"
    return snap


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CopyImage naming a KmsKeyId without Encrypted is refused and creates no image; the same
    request with Encrypted true copies the AMI to a snapshot under exactly that key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    source_key = _customer_key(ctx, kms)
    target_key = _customer_key(ctx, kms)
    source = _encrypted_ami(ctx, ec2, source_key["Arn"])

    refused_name = ctx.unique_name("sim2real-xsvc-copyami-refused-")
    got = _refusal(lambda: ec2.copy_image(
        Name=refused_name, SourceImageId=source, SourceRegion=ctx.region,
        KmsKeyId=target_key["Arn"],
        TagSpecifications=[_labels("image", refused_name), _labels("snapshot", refused_name)]))
    assert got == (_DEPENDENCY_CODE, _DEPENDENCY_MESSAGE), (
        f"KmsKeyId without Encrypted was answered {got!r}")
    leaked = ec2.describe_images(Owners=["self"], Filters=[
        {"Name": "name", "Values": [refused_name]}])["Images"]
    assert leaked == [], f"the refused copy still registered {len(leaked)} image(s)"

    copy_id = _copy(ctx, ec2, source, "keyed", Encrypted=True, KmsKeyId=target_key["Arn"])
    snap = _snapshot_of(ctx, ec2, copy_id, "keyed")
    assert snap["Encrypted"] is True, f"the keyed copy's snapshot is Encrypted={snap['Encrypted']!r}"
    named = snap.get("KmsKeyId")
    assert named == target_key["Arn"], (
        "the keyed copy's snapshot names "
        + ("no key" if not named else
           "the source's key" if named == source_key["Arn"] else "a key the request did not name"))
    used = kms.describe_key(KeyId=named)["KeyMetadata"]
    assert (used["KeyId"], used["KeyState"]) == (target_key["KeyId"], "Enabled"), (
        f"KMS reports the copy's key in state {used['KeyState']!r}, "
        f"own key {used['KeyId'] == target_key['KeyId']!r}")


_DEPENDENCY_CODE = "InvalidParameterDependency"
_DEPENDENCY_MESSAGE = "The parameter KmsKeyId requires the parameter Encrypted to be set."


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
