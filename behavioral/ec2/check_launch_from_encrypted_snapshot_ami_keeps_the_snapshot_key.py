"""launch-from-encrypted-snapshot-ami-keeps-the-snapshot-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-from-encrypted-snapshot-ami-keeps-the-snapshot-key"
GROUP = "instance-launch"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_ROOT = "/dev/xvda"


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


def _wait_for(ctx, read, done, what: str, cap_s: float = 600.0):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _wait_gone(ctx, read, not_found: str, what: str) -> None:
    """Read until the resource answers its not-found code; raise if it is still there at the deadline."""

    def absent() -> bool:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return True
            raise
        return False

    _wait_for(ctx, absent, bool, f"{what} gone")


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already pending key counts only once a read confirms it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _tag_spec(kind: str, label: str):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _zone_offering(ec2, zones):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    usable = [z for z in zones if z in offered]
    assert usable, f"no zone of the network offers {_TYPE}: zones {zones!r}, offered {sorted(offered)!r}"
    return usable[0]


def _delete_volume(ctx, ec2, volume_id: str) -> None:
    """Delete the volume and wait until it no longer describes, so its key outlives it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    _wait_gone(ctx, lambda: ec2.describe_volumes(VolumeIds=[volume_id]), "InvalidVolume.NotFound",
               f"volume {volume_id}")


def _delete_snapshot(ctx, ec2, snapshot_id: str) -> None:
    """Delete the snapshot, which a just-deregistered image can hold for a moment, and wait it out."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                break
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))
    _wait_gone(ctx, lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id]), "InvalidSnapshot.NotFound",
               f"snapshot {snapshot_id}")


def _instance(ec2, instance_id: str):
    """The instance as described, or None while a fresh id is not yet visible."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return reservations[0]["Instances"][0] if reservations else None


def _terminate(ctx, ec2, instance_id: str, root_ids: list) -> None:
    """Terminate the instance, then wait for its root volume to go, since that volume uses the key."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    else:
        _wait_for(ctx, lambda: _instance(ec2, instance_id),
                  lambda i: i is None or i["State"]["Name"] == "terminated",
                  f"instance {instance_id} terminated")
    for root_id in root_ids:
        _wait_gone(ctx, lambda: ec2.describe_volumes(VolumeIds=[root_id]), "InvalidVolume.NotFound",
                   f"root volume {root_id}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch with no encryption parameters restores an AMI's encrypted snapshot as an encrypted
    root volume under that snapshot's own customer managed KMS key, not the account's EBS key.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = "launch-encrypted-snapshot-ami"
    net = ctx.network()
    zone = _zone_offering(ec2, list(net.availability_zones))
    subnet_id = net.subnets[zone]

    key = kms.create_key(
        Description="customer managed key for an encrypted root snapshot",
        Tags=[{"TagKey": "sim2real", "TagValue": label}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_id))
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/{re.escape(key_id)}", key_arn
    ) and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"the new key must be a KMS key ARN of this account and Region, got {key_arn!r}"
    )

    source = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True, KmsKeyId=key_arn,
        TagSpecifications=_tag_spec("volume", label),
    )
    source_id = source["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", source_id), f"volume id {source_id!r}"
    ctx.on_cleanup(lambda: _delete_volume(ctx, ec2, source_id))
    _wait_for(ctx, lambda: ec2.describe_volumes(VolumeIds=[source_id])["Volumes"][0]["State"],
              lambda s: s == "available", f"volume {source_id} available")

    snap = ec2.create_snapshot(
        VolumeId=source_id, Description="sim2real encrypted root source",
        TagSpecifications=_tag_spec("snapshot", label),
    )
    snapshot_id = snap["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"snapshot id {snapshot_id!r}"
    ctx.on_cleanup(lambda: _delete_snapshot(ctx, ec2, snapshot_id))
    done = _wait_for(ctx, lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0],
                     lambda s: s["State"] == "completed", f"snapshot {snapshot_id} completed")
    assert done["Encrypted"] is True, f"a snapshot of an encrypted volume must be encrypted: {done!r}"
    snapshot_key = done.get("KmsKeyId")
    assert snapshot_key == key_arn, (
        f"the snapshot of a volume encrypted under the new key must name that key {key_arn!r}, "
        f"got {snapshot_key!r}"
    )

    image_id = ec2.register_image(
        Name=ctx.unique_name("sim2real-enc-root-"), Architecture="x86_64",
        VirtualizationType="hvm", EnaSupport=True, RootDeviceName=_ROOT,
        BlockDeviceMappings=[{"DeviceName": _ROOT, "Ebs": {
            "SnapshotId": snapshot_id, "DeleteOnTermination": True, "VolumeType": "gp3"}}],
        TagSpecifications=_tag_spec("image", label),
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"image id {image_id!r}"
    image = _wait_for(ctx, lambda: ec2.describe_images(ImageIds=[image_id])["Images"],
                      lambda imgs: bool(imgs) and imgs[0]["State"] == "available",
                      f"image {image_id} available")[0]
    mapped = [m for m in image["BlockDeviceMappings"] if m["DeviceName"] == _ROOT]
    assert len(mapped) == 1 and mapped[0]["Ebs"]["Encrypted"] is True, (
        f"the image's root mapping must report the encrypted snapshot: {image['BlockDeviceMappings']!r}"
    )

    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tag_spec("instance", label) + _tag_spec("volume", label),
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    root_ids: list = []
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id, root_ids))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r}"

    def _root_volume():
        found = _instance(ec2, instance_id)
        for m in (found or {}).get("BlockDeviceMappings", []):
            if m["DeviceName"] == _ROOT and m.get("Ebs", {}).get("VolumeId"):
                return m["Ebs"]["VolumeId"]
        return None

    root_id = _wait_for(ctx, _root_volume, bool, f"instance {instance_id} with its root volume mapped")
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", root_id), f"root volume id {root_id!r}"
    root_ids.append(root_id)
    root = ec2.describe_volumes(VolumeIds=[root_id])["Volumes"][0]

    assert root_id != source_id, "the launch must restore a new volume, not reuse the source volume"
    assert root["SnapshotId"] == snapshot_id, (
        f"the root volume must restore from the image's snapshot; it names {root['SnapshotId']!r}"
    )
    assert root["Encrypted"] is True, f"a root volume from an encrypted snapshot must stay encrypted: {root!r}"
    assert root.get("KmsKeyId") == snapshot_key, (
        f"with no KmsKeyId in the launch the root volume must keep the snapshot's key "
        f"{snapshot_key!r}, got {root.get('KmsKeyId')!r}"
    )
    assert root["Size"] == done["VolumeSize"], (
        f"with no size in the launch the root volume must match the snapshot's {done['VolumeSize']} GiB, "
        f"got {root['Size']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
