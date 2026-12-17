"""restore-from-deleted-efs-recovery-point-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-deleted-efs-recovery-point-rejected"
GROUP = "restore"
SERVICES = ["backup", "efs"]

_BUDGET_S = 1500.0
_JOB_END = {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}
_EFS_RESTORE_ACTIONS = [
    "elasticfilesystem:Restore",
    "elasticfilesystem:CreateFilesystem",
    "elasticfilesystem:DescribeFilesystems",
    "elasticfilesystem:DeleteFilesystem",
    "elasticfilesystem:TagResource",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _end(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    return time.monotonic() + cap


def _poll(read, settled, what: str, end: float):
    """Read until ``settled(value)``; back off from 2 s and raise naming the last value."""
    pause = 2.0
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} never settled; last read was {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _role(ctx, iam) -> str:
    """A role AWS Backup assumes to back up and restore file systems."""
    name = ctx.unique_name("sim2real-xsvc-efsbk-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
                       "Action": "sts:AssumeRole"},
                      {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = f"arn:{partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed),
                             "NoSuchEntity"))
    restore = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _EFS_RESTORE_ACTIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="efs-restore",
                        PolicyDocument=json.dumps(restore))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="efs-restore"),
                             "NoSuchEntity"))
    _await_assumable(ctx, arn)
    return arn


def _await_assumable(ctx, role_arn: str) -> None:
    """Assume the new role until three reads in a row succeed, so no job starts before IAM
    can hand the role out to the service."""
    sts = ctx.client("sts")
    streak = 0
    for _ in range(10):
        try:
            sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-propagation",
                            DurationSeconds=900)
            streak += 1
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            streak = 0
        if streak == 3:
            return
        time.sleep(2)
    raise AssertionError(f"the new role was not assumable three times in a row; streak {streak}")


def _file_systems(efs, token: str) -> list:
    return efs.describe_file_systems(CreationToken=token)["FileSystems"]


def _drop_file_system(efs, token: str, end: float) -> None:
    """Delete every file system made with ``token`` and wait until none answers."""
    for fs in _file_systems(efs, token):
        try:
            efs.delete_file_system(FileSystemId=fs["FileSystemId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "FileSystemNotFound":
                raise
    _poll(lambda: _file_systems(efs, token), lambda found: not found,
          f"deletion of the file system made with token {token!r}", end)


def _drop_restore(efs, backup, job_id: str, token: str, end: float) -> None:
    """Wait for the restore job to end, then delete the file system it made."""
    _poll(lambda: backup.describe_restore_job(RestoreJobId=job_id)["Status"],
          lambda s: s in _JOB_END, "the restore job before cleanup", end)
    _drop_file_system(efs, token, end)


def _drop_recovery_point(backup, vault: str, job_id: str, end: float) -> None:
    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_END, "the backup job before cleanup", end)
    rp = job.get("RecoveryPointArn")
    if not rp:
        return

    def present() -> bool:
        try:
            backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    if present():
        try:
            backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(present, lambda p: not p, "deletion of the recovery point", end)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _restore(backup, rp_arn: str, role_arn: str, source_id: str, token: str) -> str:
    metadata = {"file-system-id": source_id, "newFileSystem": "true", "Encrypted": "false",
                "PerformanceMode": "generalPurpose", "CreationToken": token}
    rid = backup.start_restore_job(RecoveryPointArn=rp_arn, IamRoleArn=role_arn,
                                   Metadata=metadata)["RestoreJobId"]
    assert isinstance(rid, str) and re.fullmatch(r"[0-9A-Za-z-]{1,128}", rid), (
        f"StartRestoreJob returned a RestoreJobId of unexpected form ({len(str(rid))} chars)")
    return rid


def _restored(efs, backup, rid: str, token: str, end: float) -> dict:
    """Wait for restore ``rid`` to complete and return the file system it made."""
    job = _poll(lambda: backup.describe_restore_job(RestoreJobId=rid),
                lambda j: j["Status"] in _JOB_END, "the restore job", end)
    assert job["Status"] == "COMPLETED", f"the restore job ended {job['Status']!r}"
    found = _poll(lambda: _file_systems(efs, token),
                  lambda f: bool(f) and f[0]["LifeCycleState"] == "available",
                  "the restored file system", end)
    assert len(found) == 1, f"{len(found)} file systems carry one restore's token"
    assert job["CreatedResourceArn"] == found[0]["FileSystemArn"], (
        "the restore job's CreatedResourceArn is not the file system its token names")
    return found[0]


def _read_point(backup, vault: str, rp_arn: str):
    """The recovery point's Status, or the (code, message) its read is refused with."""
    try:
        return backup.describe_recovery_point(BackupVaultName=vault,
                                              RecoveryPointArn=rp_arn)["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


def _points_of(backup, resource_arn: str) -> list:
    arns, kwargs = [], {"ResourceArn": resource_arn}
    while True:
        page = backup.list_recovery_points_by_resource(**kwargs)
        arns += [r["RecoveryPointArn"] for r in page["RecoveryPoints"]]
        if not page.get("NextToken"):
            return arns
        kwargs["NextToken"] = page["NextToken"]


# depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup — the canonical backup service role
@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """An EFS recovery point restores to a new file system until it is deleted; after
    DeleteRecoveryPoint the same restore is refused with InvalidParameterValueException.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/deleting-backups.html
    """
    backup = ctx.client("backup")
    efs = ctx.client("efs")
    iam = ctx.client("iam")
    end = _end(ctx, _BUDGET_S)

    role_arn = _role(ctx, iam)
    vault = ctx.unique_name("sim2real-xsvc-efsvault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))

    source_token = ctx.unique_name("sim2real-xsvc-efssrc-")
    source_id = efs.create_file_system(
        CreationToken=source_token, PerformanceMode="generalPurpose", Encrypted=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FileSystemId"]
    ctx.on_cleanup(lambda: _drop_file_system(efs, source_token, _end(ctx, 300.0)))
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", source_id), "the new file system id is not fs-<hex>"
    fs = _poll(lambda: efs.describe_file_systems(FileSystemId=source_id)["FileSystems"][0],
               lambda f: f["LifeCycleState"] == "available", "the source file system", end)
    fs_arn = fs["FileSystemArn"]
    assert re.fullmatch(rf"arn:[^:]+:elasticfilesystem:{re.escape(ctx.region)}:{ctx.account}"
                        rf":file-system/{re.escape(source_id)}", fs_arn), (
        "the file system ARN does not name this Region, account and file system id")

    job_id = backup.start_backup_job(BackupVaultName=vault, ResourceArn=fs_arn,
                                     IamRoleArn=role_arn)["BackupJobId"]
    ctx.on_cleanup(lambda: _drop_recovery_point(backup, vault, job_id, _end(ctx, 600.0)))
    done = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                 lambda j: j["State"] in _JOB_END, "the backup job", end)
    assert done["State"] == "COMPLETED", f"the EFS backup job ended {done['State']!r}"
    rp_arn = done["RecoveryPointArn"]
    assert re.fullmatch(rf"arn:[^:]+:backup:{re.escape(ctx.region)}:{ctx.account}"
                        r":recovery-point:[0-9A-Za-z-]+", rp_arn), (
        "the backup job's RecoveryPointArn does not name this Region and account")

    first = ctx.unique_name("sim2real-xsvc-efsrst-")
    rid = _restore(backup, rp_arn, role_arn, source_id, first)
    ctx.on_cleanup(lambda: _drop_restore(efs, backup, rid, first, _end(ctx, 600.0)))
    restored = _restored(efs, backup, rid, first, end)
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", restored["FileSystemId"]), (
        "the restored file system id is not fs-<hex>")
    assert restored["FileSystemId"] != source_id, "the restore reused the source file system"

    backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    described = _poll(lambda: _read_point(backup, vault, rp_arn),
                      lambda got: isinstance(got, tuple), "the deleted recovery point", end)
    assert described == ("ResourceNotFoundException", "Cannot find recovery point"), (
        f"reading the deleted recovery point gave {described!r}")
    listed = _poll(lambda: _points_of(backup, fs_arn), lambda arns: rp_arn not in arns,
                   "the recovery point leaving the file system's list", end)
    assert rp_arn not in listed, "the deleted recovery point is still listed for the file system"

    second = ctx.unique_name("sim2real-xsvc-efsrst-")
    ctx.on_cleanup(lambda: _drop_file_system(efs, second, _end(ctx, 300.0)))
    refused = _refusal(lambda: _restore(backup, rp_arn, role_arn, source_id, second))
    assert refused == ("InvalidParameterValueException", "Cannot find recovery point"), (
        f"restoring from the deleted recovery point gave {refused!r}")
    assert _file_systems(efs, second) == [], "the refused restore created a file system"
    kept = _file_systems(efs, first)
    assert [f["LifeCycleState"] for f in kept] == ["available"], (
        f"the file system restored before the delete reads {kept!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
