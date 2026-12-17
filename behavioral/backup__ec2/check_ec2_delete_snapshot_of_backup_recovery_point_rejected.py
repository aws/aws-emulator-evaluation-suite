"""ec2-delete-snapshot-of-backup-recovery-point-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-delete-snapshot-of-backup-recovery-point-rejected"
GROUP = "ownership"
SERVICES = ["backup", "ec2"]

_BACKUP_POLICY = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
_JOB_DONE = {"COMPLETED", "ABORTED", "FAILED", "EXPIRED", "PARTIAL"}
_JOB_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _gone(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only the given not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but it returned {out!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 120.0))
    return time.monotonic() + budget


def _wait(what: str, read, done, ctx, cap: float, pause: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when the deadline passes."""
    end = _deadline(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(pause)


def _snapshot_state(ec2, snap_id: str) -> str:
    try:
        snaps = ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return "absent"
        raise
    return snaps[0]["State"] if snaps else "absent"


def _backup_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-bkrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BACKUP_POLICY)
    ctx.on_cleanup(_gone(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BACKUP_POLICY),
                         "NoSuchEntity"))
    # fixed-wait: IAM exposes no readiness signal for a new role; the first use also retries.
    time.sleep(10)
    return arn


def _start_backup(ctx, backup, vault: str, volume_arn: str, role_arn: str) -> str:
    """StartBackupJob, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return backup.start_backup_job(
                BackupVaultName=vault, ResourceArn=volume_arn, IamRoleArn=role_arn,
                RecoveryPointTags={"sim2real": CHECK},
            )["BackupJobId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("StartBackupJob was never accepted")


def _drop_recovery_point(ctx, backup, ec2, vault: str, rp_arn: str, snap_id: str) -> None:
    try:
        backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait("the recovery point's snapshot removal", lambda: _snapshot_state(ec2, snap_id),
          lambda s: s == "absent", ctx, 300.0, 5.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """EC2 refuses DeleteSnapshot on the snapshot an AWS Backup job made, and the snapshot stays;
    a plain snapshot of the same volume deletes through EC2, and DeleteRecoveryPoint removes it.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/deleting-backups.html
    """
    ec2 = ctx.client("ec2")
    backup = ctx.client("backup")
    iam = ctx.client("iam")

    role_arn = _backup_role(ctx, iam)

    vault = ctx.unique_name("sim2real-xsvc-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_gone(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                         "ResourceNotFoundException"))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region!r}"
    vol_tags = [{"ResourceType": "volume",
                 "Tags": [{"Key": "sim2real", "Value": CHECK},
                          {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vol-")}]}]
    volume_id = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                                  TagSpecifications=vol_tags)["VolumeId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id {volume_id!r}"
    _wait("the volume", lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
          lambda s: s in ("available", "error"), ctx, 300.0)

    # Control: a snapshot EC2 itself made of the same volume deletes through EC2.
    plain = ec2.create_snapshot(
        VolumeId=volume_id, Description="sim2real plain snapshot",
        TagSpecifications=[{"ResourceType": "snapshot",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["SnapshotId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_snapshot(SnapshotId=plain), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", plain), f"snapshot id {plain!r}"
    state = _wait("the plain snapshot", lambda: _snapshot_state(ec2, plain),
                  lambda s: s in ("completed", "error", "absent"), ctx, 600.0, 5.0)
    assert state == "completed", f"the plain snapshot ended {state!r}, expected 'completed'"
    ec2.delete_snapshot(SnapshotId=plain)
    state = _wait("the plain snapshot's deletion", lambda: _snapshot_state(ec2, plain),
                  lambda s: s == "absent", ctx, 120.0)

    job_id = _start_backup(ctx, backup, vault, f"arn:{_partition(role_arn)}:ec2:{ctx.region}:"
                           f"{ctx.account}:volume/{volume_id}", role_arn)
    # A job left running by an aborted check finishes before its recovery point is removed.
    ctx.on_cleanup(lambda: _finish_job(ctx, backup, ec2, vault, job_id))
    assert re.fullmatch(_JOB_ID, job_id), f"backup job id {job_id!r} is not a lower-case UUID"
    job = _wait("the backup job", lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_DONE, ctx, 1200.0, 10.0)  # poll-interval: a job runs minutes
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r} ({job.get('StatusMessage')!r}), expected 'COMPLETED'")
    rp_arn = job["RecoveryPointArn"]
    found = re.fullmatch(rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::snapshot/(snap-[0-9a-f]{{8,17}})",
                         rp_arn)
    assert found, f"an EBS recovery point ARN names an EC2 snapshot; got {rp_arn!r}"
    snap_id = found.group(1)
    state = _wait("the backup snapshot", lambda: _snapshot_state(ec2, snap_id),
                  lambda s: s in ("completed", "error", "absent"), ctx, 300.0)
    assert state == "completed", f"the snapshot behind the recovery point is {state!r}"

    got = _refusal(lambda: ec2.delete_snapshot(SnapshotId=snap_id))
    managed = ("This snapshot is managed by the AWS Backup service and cannot be deleted via EC2 "
               "APIs. If you wish to delete this snapshot, please do so via the Backup console.")
    assert got == ("InvalidParameterValue", managed), (
        f"DeleteSnapshot on a Backup-managed snapshot answered {got!r}")

    state = _snapshot_state(ec2, snap_id)
    assert state == "completed", f"after the refused delete the snapshot is {state!r}"
    rp = backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    assert rp["Status"] == "COMPLETED", f"recovery point status {rp['Status']!r} after the refusal"

    _drop_recovery_point(ctx, backup, ec2, vault, rp_arn, snap_id)


def _partition(arn: str) -> str:
    return arn.split(":", 2)[1]


def _finish_job(ctx, backup, ec2, vault: str, job_id: str) -> None:
    job = _wait("the backup job in cleanup", lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_DONE, ctx, 900.0, 10.0)  # poll-interval: a job runs minutes
    rp_arn = job.get("RecoveryPointArn")
    if not rp_arn or job["State"] != "COMPLETED":
        return
    snap_id = rp_arn.rsplit("/", 1)[1]
    _drop_recovery_point(ctx, backup, ec2, vault, rp_arn, snap_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
