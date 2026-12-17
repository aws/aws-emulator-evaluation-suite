"""deleted-ebs-recovery-point-snapshot-seeding-a-volume-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-ebs-recovery-point-snapshot-seeding-a-volume-rejected"
GROUP = "recovery-point-lifecycle"
SERVICES = ["backup", "ec2"]

_JOB_DONE = {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}


def _ignoring(undo, *gone: str):
    """Cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _until(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    return time.monotonic() + cap


def _poll(read, settled, what: str, end: float):
    """Read until ``settled(value)``, backing off from 2 s; raise with the last value at ``end``."""
    gap = 2.0
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 20.0)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _backup_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-bkd-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = (f"arn:{arn.split(':')[1]}:iam::aws:policy/service-role/"
              "AWSBackupServiceRolePolicyForBackup")
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_ignoring(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy), "NoSuchEntity"))
    return arn


def _remove_volume(ec2, volume_id: str) -> None:
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    ec2.get_waiter("volume_deleted").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _recovery_point_gone(backup, vault: str, rp_arn: str) -> bool:
    try:
        backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_recovery_point(backup, vault: str, job_id: str, end: float) -> None:
    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_DONE, "backup job before cleanup", end)
    rp_arn = job.get("RecoveryPointArn")
    if not rp_arn:
        return
    try:
        backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _poll(lambda: _recovery_point_gone(backup, vault, rp_arn), bool,
          "recovery point deletion", time.monotonic() + 300)


def _snapshot_state(ec2, snapshot_id: str):
    try:
        return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return None
        raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """Deleting an EBS recovery point in Backup deletes its EC2 snapshot: a volume the snapshot
    seeded before the delete is refused after it with InvalidSnapshot.NotFound.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/deleting-backups.html
    """
    backup = ctx.client("backup")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    role_arn = _backup_role(ctx, iam)
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available availability zone"
    zone = zones[0]
    tag_spec = [{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    vault = ctx.unique_name("sim2real-xsvc-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_ignoring(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))

    source_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", TagSpecifications=tag_spec,
    )["VolumeId"]
    ctx.on_cleanup(lambda: _remove_volume(ec2, source_id))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", source_id), f"volume id {source_id!r}"
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[source_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    source_arn = f"arn:{role_arn.split(':')[1]}:ec2:{ctx.region}:{ctx.account}:volume/{source_id}"

    # fixed-wait: a new role's trust is not assumable by the service at once and no API reports it
    time.sleep(10)
    job_id = None
    for attempt in range(6):
        try:
            job_id = backup.start_backup_job(
                BackupVaultName=vault, ResourceArn=source_arn, IamRoleArn=role_arn,
                RecoveryPointTags={"sim2real": CHECK},
            )["BackupJobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _remove_recovery_point(backup, vault, job_id, _until(ctx, 900)))

    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_DONE, "EBS backup job", _until(ctx, 1200))
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r}: {job.get('StatusMessage')!r}")
    rp_arn = job["RecoveryPointArn"]
    match = re.fullmatch(
        rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::snapshot/(snap-[0-9a-f]{{8,17}})", rp_arn)
    assert match, f"an EBS recovery point is its snapshot; got an ARN shaped {rp_arn!r}"
    snapshot_id = match.group(1)

    snap = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]
    assert (snap["State"], snap["VolumeId"]) == ("completed", source_id), (
        f"the recovery point's snapshot is {snap['State']!r} of a volume "
        f"{'matching' if snap['VolumeId'] == source_id else 'other than'} the source")

    seeded_id = ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snapshot_id, VolumeType="gp3",
        TagSpecifications=tag_spec,
    )["VolumeId"]
    ctx.on_cleanup(lambda: _remove_volume(ec2, seeded_id))
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[seeded_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    seeded = ec2.describe_volumes(VolumeIds=[seeded_id])["Volumes"][0]
    assert (seeded["SnapshotId"], seeded["Size"]) == (snapshot_id, 1), (
        f"control volume came from {seeded['SnapshotId']!r} at {seeded['Size']!r} GiB")
    _remove_volume(ec2, seeded_id)

    backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    _poll(lambda: _recovery_point_gone(backup, vault, rp_arn), bool,
          "recovery point deletion", _until(ctx, 300))
    _poll(lambda: _snapshot_state(ec2, snapshot_id), lambda s: s is None,
          "the recovery point's snapshot after the delete", _until(ctx, 300))

    def seed_again():
        made = ec2.create_volume(
            AvailabilityZone=zone, SnapshotId=snapshot_id, VolumeType="gp3",
            TagSpecifications=tag_spec,
        )["VolumeId"]
        ctx.on_cleanup(lambda: _remove_volume(ec2, made))
        return made

    got = _refusal(seed_again)
    rp_got = _refusal(
        lambda: backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn))
    assert got == ("InvalidSnapshot.NotFound", "Snapshot does not exist"), (
        f"seeding a volume from the deleted recovery point's snapshot answered {got!r}; "
        f"the recovery point read answered {rp_got!r}")
    assert rp_got == ("ResourceNotFoundException", "Cannot find recovery point"), (
        f"reading the deleted recovery point answered {rp_got!r}")
    listed = [
        rp["RecoveryPointArn"]
        for page in backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
            BackupVaultName=vault)
        for rp in page["RecoveryPoints"]
    ]
    assert rp_arn not in listed, "the deleted recovery point still lists in its vault"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
