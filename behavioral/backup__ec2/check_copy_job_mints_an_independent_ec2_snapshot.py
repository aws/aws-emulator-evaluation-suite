"""copy-job-mints-an-independent-ec2-snapshot."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-job-mints-an-independent-ec2-snapshot"
GROUP = "copy"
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
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN {arn!r} does not name the created role")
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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """A Backup copy of an EBS recovery point is a second EC2 snapshot carrying the recovery point
    tags, and deleting the copy's recovery point removes only that snapshot, never the source.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/recov-point-create-a-copy.html
    """
    ec2 = ctx.client("ec2")
    backup = ctx.client("backup")
    iam = ctx.client("iam")

    role_arn = _backup_role(ctx, iam)

    vaults = []
    for label in ("src", "dst"):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        arn = backup.create_backup_vault(BackupVaultName=name,
                                         BackupVaultTags={"sim2real": CHECK})["BackupVaultArn"]
        ctx.on_cleanup(_gone(lambda n=name: backup.delete_backup_vault(BackupVaultName=n),
                             "ResourceNotFoundException"))
        vaults.append((name, arn))
    (src_vault, _), (dst_vault, dst_arn) = vaults
    assert re.fullmatch(rf"arn:[^:]+:backup:{re.escape(ctx.region)}:{ctx.account}:backup-vault:"
                        rf"{re.escape(dst_vault)}", dst_arn), f"vault ARN {dst_arn!r}"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region!r}"
    vol_tags = [{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    volume_id = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                                  TagSpecifications=vol_tags)["VolumeId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id {volume_id!r}"
    _wait("the volume", lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
          lambda s: s in ("available", "error"), ctx, 300.0)
    volume_arn = f"arn:{_partition(role_arn)}:ec2:{ctx.region}:{ctx.account}:volume/{volume_id}"

    job_id = _start_backup(ctx, backup, src_vault, volume_arn, role_arn)
    ctx.on_cleanup(lambda: _finish_job(ctx, backup, ec2, src_vault, job_id))
    assert re.fullmatch(_JOB_ID, job_id), f"backup job id {job_id!r} is not a lower-case UUID"
    job = _wait("the backup job", lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_DONE, ctx, 1200.0, 10.0)  # poll-interval: a job runs minutes
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r} ({job.get('StatusMessage')!r}), expected 'COMPLETED'")
    src_rp = job["RecoveryPointArn"]
    src_snap = _snapshot_of(ctx, src_rp)

    copy_id = backup.start_copy_job(RecoveryPointArn=src_rp, SourceBackupVaultName=src_vault,
                                    DestinationBackupVaultArn=dst_arn, IamRoleArn=role_arn)["CopyJobId"]
    ctx.on_cleanup(lambda: _finish_copy(ctx, backup, ec2, dst_vault, copy_id))
    assert re.fullmatch(_JOB_ID, copy_id), f"copy job id {copy_id!r} is not a lower-case UUID"
    copy = _wait("the copy job", lambda: backup.describe_copy_job(CopyJobId=copy_id)["CopyJob"],
                 lambda j: j["State"] in ("COMPLETED", "FAILED", "PARTIAL"), ctx, 1200.0, 10.0)  # poll-interval: a copy runs minutes
    assert copy["State"] == "COMPLETED", (
        f"copy job ended {copy['State']!r} ({copy.get('StatusMessage')!r}), expected 'COMPLETED'")
    dst_rp = copy["DestinationRecoveryPointArn"]
    dst_snap = _snapshot_of(ctx, dst_rp)
    assert dst_snap != src_snap, "the copy names the source snapshot instead of a new one"

    for snap in (src_snap, dst_snap):
        state = _wait(f"snapshot {snap}", lambda s=snap: _snapshot_state(ec2, s),
                      lambda s: s in ("completed", "error", "absent"), ctx, 300.0)
        assert state == "completed", f"a recovery point's snapshot is {state!r}, expected 'completed'"

    copied = ec2.describe_snapshots(SnapshotIds=[dst_snap])["Snapshots"][0]
    snap_tags = {t["Key"]: t["Value"] for t in copied.get("Tags", [])}
    assert snap_tags.get("sim2real") == CHECK, f"the copied snapshot's tags are {snap_tags!r}"

    listed = _wait("the destination vault listing", lambda: _listed(backup, dst_vault),
                   lambda arns: arns == [dst_rp], ctx, 120.0)
    assert listed == [dst_rp], f"destination vault lists {len(listed)} recovery point(s)"
    dst_desc = backup.describe_recovery_point(BackupVaultName=dst_vault, RecoveryPointArn=dst_rp)
    assert dst_desc["ResourceArn"] == volume_arn, "the copy does not name the source volume"
    assert dst_desc["SourceBackupVaultArn"] == vaults[0][1], "the copy does not name its source vault"

    _drop_recovery_point(ctx, backup, ec2, dst_vault, dst_rp, dst_snap)
    state = _snapshot_state(ec2, src_snap)
    assert state == "completed", f"deleting the copy left the source snapshot {state!r}"
    _drop_recovery_point(ctx, backup, ec2, src_vault, src_rp, src_snap)


def _listed(backup, vault: str) -> list:
    pages = backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
        BackupVaultName=vault)
    return [rp["RecoveryPointArn"] for page in pages for rp in page["RecoveryPoints"]]


def _snapshot_of(ctx, rp_arn: str) -> str:
    found = re.fullmatch(rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::snapshot/(snap-[0-9a-f]{{8,17}})",
                         rp_arn)
    assert found, f"an EBS recovery point ARN names an EC2 snapshot; got {rp_arn!r}"
    return found.group(1)


def _finish_copy(ctx, backup, ec2, vault: str, copy_id: str) -> None:
    job = _wait("the copy job in cleanup", lambda: backup.describe_copy_job(CopyJobId=copy_id)["CopyJob"],
                lambda j: j["State"] in ("COMPLETED", "FAILED", "PARTIAL"), ctx, 900.0, 10.0)  # poll-interval: a copy runs minutes
    rp_arn = job.get("DestinationRecoveryPointArn")
    if rp_arn and job["State"] == "COMPLETED":
        _drop_recovery_point(ctx, backup, ec2, vault, rp_arn, rp_arn.rsplit("/", 1)[1])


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
