"""encrypted-mapping-of-an-owned-encrypted-snapshot-keeps-the-snapshot-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "encrypted-mapping-of-an-owned-encrypted-snapshot-keeps-the-snapshot-key"
GROUP = "ebs-encryption"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_DATA_DEVICE = "/dev/sdf"


def _poll(read, done, what, budget_s):
    """Call ``read`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _read_or_none(fn, gone_code):
    """``fn()``, or None when it answers the resource's not-found code."""
    try:
        return fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == gone_code:
            return None
        raise


def _volume(ec2, volume_id):
    found = _read_or_none(
        lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"], "InvalidVolume.NotFound"
    )
    return found[0] if found else None


def _snapshot_state(ec2, snapshot_id):
    found = _read_or_none(
        lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"],
        "InvalidSnapshot.NotFound",
    )
    return found[0]["State"] if found else None


def _instance(ec2, instance_id):
    found = _read_or_none(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"],
        "InvalidInstanceID.NotFound",
    )
    return found[0]["Instances"][0] if found else None


def _schedule_key_deletion(kms, key_id):
    """Schedule the key's deletion; an already pending key counts only once a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_volume(ec2, volume_id, budget_s=300.0):
    """Delete the volume and wait until EC2 no longer reports it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    _poll(
        lambda: _volume(ec2, volume_id),
        lambda v: v is None or v["State"] == "deleted",
        f"deletion of volume {volume_id}",
        budget_s,
    )


def _delete_snapshot(ec2, snapshot_id, budget_s=300.0):
    """Delete the snapshot and wait until EC2 no longer reports it."""
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise
    _poll(
        lambda: _snapshot_state(ec2, snapshot_id),
        lambda s: s is None,
        f"deletion of snapshot {snapshot_id}",
        budget_s,
    )


def _terminate(ec2, instance_id, budget_s=600.0):
    """Terminate the instance, wait for it, then wait for every volume it had to be gone."""
    found = _instance(ec2, instance_id)
    if found is None:
        return
    volumes = [m["Ebs"]["VolumeId"] for m in found.get("BlockDeviceMappings", [])]
    ec2.terminate_instances(InstanceIds=[instance_id])
    _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: i is None or i["State"]["Name"] == "terminated",
        f"termination of {instance_id}",
        budget_s,
    )
    for vid in volumes:
        _poll(
            lambda v=vid: _volume(ec2, v),
            lambda v: v is None or v["State"] == "deleted",
            f"removal of volume {vid} after termination",
            budget_s,
        )


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A launch mapping that sets Encrypted with no KmsKeyId over an encrypted snapshot the caller
    owns restores a volume under that snapshot's own key, not the account's default EBS key.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/encryption-examples.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    net = ctx.network()
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public parameter gave no AMI id: {ami!r}"

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}: {net.availability_zones!r}"
    zone = zones[0]

    marker = ctx.unique_name("sim2real-ebskey-")
    tag = [{"Key": "sim2real", "Value": marker}]
    key = kms.create_key(
        Description=marker,
        Tags=[{"TagKey": "sim2real", "TagValue": marker}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_deletion(kms, kid))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), f"key ARN {key_arn!r}"

    source = ec2.create_volume(
        AvailabilityZone=zone,
        Size=1,
        VolumeType="gp3",
        Encrypted=True,
        KmsKeyId=key_arn,
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )
    source_id = source["VolumeId"]
    ctx.on_cleanup(lambda vid=source_id: _delete_volume(ec2, vid))
    assert re.fullmatch(r"vol-[0-9a-f]{17}", source_id), f"volume id {source_id!r}"
    _poll(
        lambda: _volume(ec2, source_id),
        lambda v: v is not None and v["State"] == "available",
        "the source volume becoming available",
        300.0,
    )

    snap = ec2.create_snapshot(
        VolumeId=source_id,
        Description=marker,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )
    snapshot_id = snap["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _delete_snapshot(ec2, sid))
    assert re.fullmatch(r"snap-[0-9a-f]{17}", snapshot_id), f"snapshot id {snapshot_id!r}"
    state = _poll(
        lambda: _snapshot_state(ec2, snapshot_id),
        lambda s: s in ("completed", "error"),
        "the snapshot completing",
        900.0,
    )
    assert state == "completed", f"snapshot ended {state!r}"
    shot = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]
    assert shot["Encrypted"] is True and shot["KmsKeyId"] == key_arn, (
        f"snapshot must be encrypted under the check's key, got "
        f"Encrypted={shot['Encrypted']!r} KmsKeyId matches={shot.get('KmsKeyId') == key_arn!r}"
    )

    launched = ec2.run_instances(
        ImageId=ami,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=net.subnets[zone],
        BlockDeviceMappings=[
            {
                "DeviceName": _DATA_DEVICE,
                "Ebs": {
                    "SnapshotId": snapshot_id,
                    "Encrypted": True,
                    "VolumeType": "gp3",
                    "DeleteOnTermination": True,
                },
            }
        ],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag},
            {"ResourceType": "volume", "Tags": tag},
        ],
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid), holds_earlier=True)
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id {instance_id!r}"

    running = _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] in ("running", "terminated"),
        "the instance reaching running",
        600.0,
    )
    assert running["State"]["Name"] == "running", (
        f"instance ended {running['State']!r} with reason {running.get('StateReason')!r}"
    )
    mapped = {m["DeviceName"]: m["Ebs"]["VolumeId"] for m in running["BlockDeviceMappings"]}
    assert _DATA_DEVICE in mapped, f"no volume mapped at {_DATA_DEVICE}: {sorted(mapped)!r}"

    restored = _volume(ec2, mapped[_DATA_DEVICE])
    assert restored is not None, f"volume at {_DATA_DEVICE} cannot be described"
    assert restored["SnapshotId"] == snapshot_id, (
        f"volume at {_DATA_DEVICE} was not restored from the check's snapshot"
    )
    assert restored["Encrypted"] is True, f"restored volume Encrypted={restored['Encrypted']!r}"
    assert restored.get("KmsKeyId") == key_arn, (
        f"restored volume must stay under the snapshot's key; KmsKeyId is "
        f"{'absent' if 'KmsKeyId' not in restored else 'a different key'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
