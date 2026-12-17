"""restored-ebs-volume-carries-source-tags-only-when-copy-is-requested."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restored-ebs-volume-carries-source-tags-only-when-copy-is-requested"
GROUP = "restore"
SERVICES = ["backup", "ec2"]

_BACKUP_DONE = {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}
_RESTORE_DONE = {"COMPLETED", "FAILED", "ABORTED"}
_RESTORE_ACTIONS = [
    "ec2:CreateVolume",
    "ec2:CreateTags",
    "ec2:DescribeVolumes",
    "ec2:DescribeSnapshots",
    "ec2:DescribeTags",
    "ec2:DescribeAvailabilityZones",
]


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    return time.monotonic() + cap


def _wait_for(read, done, what: str, end: float):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value at ``end``."""
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _service_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-bkr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    managed = f"arn:{partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_ignoring(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"))
    restore = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _RESTORE_ACTIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="restore-volumes",
                        PolicyDocument=json.dumps(restore))
    ctx.on_cleanup(_ignoring(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="restore-volumes"),
        "NoSuchEntity"))
    return arn


def _zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available availability zone"
    return zones[0]


def _drop_volume(ec2, volume_id: str) -> None:
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    ec2.get_waiter("volume_deleted").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _drop_recovery_point(backup, vault: str, job_id: str, end: float) -> None:
    job = _wait_for(lambda: backup.describe_backup_job(BackupJobId=job_id),
                    lambda j: j["State"] in _BACKUP_DONE, "backup job before cleanup", end)
    rp = job.get("RecoveryPointArn")
    if not rp:
        return
    try:
        backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def gone() -> bool:
        try:
            backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(gone, bool, "recovery point deletion", time.monotonic() + 300)


def _drop_restored(backup, ec2, job_id: str, end: float) -> None:
    job = _wait_for(lambda: backup.describe_restore_job(RestoreJobId=job_id),
                    lambda j: j["Status"] in _RESTORE_DONE, "restore job before cleanup", end)
    created = job.get("CreatedResourceArn")
    if created:
        _drop_volume(ec2, created.rsplit("/", 1)[1])


def _volume_tags(ec2, volume_id: str) -> dict:
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    return {t["Key"]: t["Value"] for t in vol.get("Tags", [])}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """Two restores of one EBS recovery point: only the one with CopySourceTagsToRestoredResource
    true yields a volume carrying the source volume's tags; the default leaves them off.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-a-backup.html
    """
    backup = ctx.client("backup")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    role_arn = _service_role(ctx, iam)
    zone = _zone(ec2)

    vault = ctx.unique_name("sim2real-xsvc-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_ignoring(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))

    marker_key = "restore-tag-probe"
    marker = ctx.unique_name("src-")
    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": marker_key, "Value": marker}]}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _drop_volume(ec2, volume_id))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id {volume_id!r}"
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    volume_arn = f"arn:{role_arn.split(':')[1]}:ec2:{ctx.region}:{ctx.account}:volume/{volume_id}"

    # fixed-wait: a new role's trust is not assumable by the service at once and no API reports it
    time.sleep(10)
    job_id = None
    for attempt in range(6):
        try:
            job_id = backup.start_backup_job(
                BackupVaultName=vault, ResourceArn=volume_arn, IamRoleArn=role_arn,
                RecoveryPointTags={"sim2real": CHECK},
            )["BackupJobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _drop_recovery_point(backup, vault, job_id, _deadline(ctx, 900)))

    job = _wait_for(lambda: backup.describe_backup_job(BackupJobId=job_id),
                    lambda j: j["State"] in _BACKUP_DONE, "EBS backup job", _deadline(ctx, 1200))
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r}: {job.get('StatusMessage')!r}")
    rp_arn = job["RecoveryPointArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::snapshot/snap-[0-9a-f]{{8,17}}", rp_arn
    ), f"an EBS recovery point is its snapshot; got an ARN shaped {rp_arn!r}"

    stored = backup.get_recovery_point_restore_metadata(
        BackupVaultName=vault, RecoveryPointArn=rp_arn)["RestoreMetadata"]
    metadata = {"availabilityZone": zone, "volumeType": "gp3", "volumeSize": "1",
                "encrypted": stored.get("encrypted", "false")}

    plain_id = backup.start_restore_job(
        RecoveryPointArn=rp_arn, Metadata=metadata, IamRoleArn=role_arn, ResourceType="EBS",
    )["RestoreJobId"]
    ctx.on_cleanup(lambda: _drop_restored(backup, ec2, plain_id, _deadline(ctx, 600)))
    copied_id = backup.start_restore_job(
        RecoveryPointArn=rp_arn, Metadata=metadata, IamRoleArn=role_arn, ResourceType="EBS",
        CopySourceTagsToRestoredResource=True,
    )["RestoreJobId"]
    ctx.on_cleanup(lambda: _drop_restored(backup, ec2, copied_id, _deadline(ctx, 600)))

    end = _deadline(ctx, 900)
    restored = {}
    for label, rid in (("default", plain_id), ("copy", copied_id)):
        rjob = _wait_for(lambda r=rid: backup.describe_restore_job(RestoreJobId=r),
                         lambda j: j["Status"] in _RESTORE_DONE, f"{label} restore job", end)
        assert rjob["Status"] == "COMPLETED", (
            f"{label} restore ended {rjob['Status']!r}: {rjob.get('StatusMessage')!r}")
        created = rjob["CreatedResourceArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:ec2:{re.escape(ctx.region)}:{ctx.account}:volume/vol-[0-9a-f]{{8,17}}",
            created,
        ), f"{label} restore created a resource shaped {created!r}, not a volume"
        restored[label] = created.rsplit("/", 1)[1]

    assert restored["default"] != restored["copy"] != volume_id, (
        f"two restores must create two new volumes; got {sorted(set(restored.values()))!r}")
    for label, vid in restored.items():
        vol = ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0]
        assert (vol["AvailabilityZone"], vol["Size"], vol["VolumeType"]) == (zone, 1, "gp3"), (
            f"{label} restored volume is {vol['AvailabilityZone']!r}/{vol['Size']!r}/"
            f"{vol['VolumeType']!r}, expected {zone!r}/1/'gp3'")
        assert vol.get("SnapshotId") == rp_arn.rsplit("/", 1)[1], (
            f"{label} restored volume came from {vol.get('SnapshotId')!r}, not the recovery point")

    copied_tags = _wait_for(lambda: _volume_tags(ec2, restored["copy"]),
                            lambda t: t.get(marker_key) == marker,
                            "source tag on the copy-tags volume", _deadline(ctx, 120))
    assert copied_tags.get("sim2real") == CHECK, (
        f"copy-tags volume lacks the source's sim2real tag: {copied_tags!r}")
    for _ in range(3):
        plain_tags = _volume_tags(ec2, restored["default"])
        assert marker_key not in plain_tags and "sim2real" not in plain_tags, (
            f"the default restore copied source tags onto its volume: {plain_tags!r}")
        time.sleep(2)

    for vid in restored.values():
        _drop_volume(ec2, vid)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
