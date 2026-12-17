"""efs-restore-copies-source-tags-only-when-requested."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "efs-restore-copies-source-tags-only-when-requested"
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


def _tag_map(efs, fs_id: str) -> dict:
    return {t["Key"]: t["Value"] for t in efs.list_tags_for_resource(ResourceId=fs_id)["Tags"]}


# depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup — the canonical backup service role
@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """Restoring one EFS recovery point to two new file systems: only the restore with
    CopySourceTagsToRestoredResource true yields a file system carrying the source's tags.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-efs.html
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

    marker = ctx.unique_name("origin-")
    source_token = ctx.unique_name("sim2real-xsvc-efssrc-")
    source = efs.create_file_system(
        CreationToken=source_token, PerformanceMode="generalPurpose", Encrypted=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "restore-origin", "Value": marker}],
    )
    source_id = source["FileSystemId"]
    ctx.on_cleanup(lambda: _drop_file_system(efs, source_token, _end(ctx, 300.0)))
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", source_id), "the new file system id is not fs-<hex>"
    fs = _poll(lambda: efs.describe_file_systems(FileSystemId=source_id)["FileSystems"][0],
               lambda f: f["LifeCycleState"] == "available", "the source file system", end)
    assert re.fullmatch(rf"arn:[^:]+:elasticfilesystem:{re.escape(ctx.region)}:{ctx.account}"
                        rf":file-system/{re.escape(source_id)}", fs["FileSystemArn"]), (
        "the file system ARN does not name this Region, account and file system id")

    job = backup.start_backup_job(BackupVaultName=vault, ResourceArn=fs["FileSystemArn"],
                                  IamRoleArn=role_arn)
    job_id = job["BackupJobId"]
    ctx.on_cleanup(lambda: _drop_recovery_point(backup, vault, job_id, _end(ctx, 600.0)))
    done = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                 lambda j: j["State"] in _JOB_END, "the backup job", end)
    assert done["State"] == "COMPLETED", f"the EFS backup job ended {done['State']!r}"
    rp_arn = done["RecoveryPointArn"]
    assert re.fullmatch(rf"arn:[^:]+:backup:{re.escape(ctx.region)}:{ctx.account}"
                        r":recovery-point:[0-9A-Za-z-]+", rp_arn), (
        "the backup job's RecoveryPointArn does not name this Region and account")

    meta = backup.get_recovery_point_restore_metadata(
        BackupVaultName=vault, RecoveryPointArn=rp_arn)["RestoreMetadata"]
    assert meta.get("file-system-id") == source_id, (
        f"restore metadata names file system {meta.get('file-system-id')!r}, not the source")

    restores = {}
    for copy in (True, False):
        token = ctx.unique_name("sim2real-xsvc-efsrst-")
        metadata = {"file-system-id": source_id, "newFileSystem": "true", "Encrypted": "false",
                    "PerformanceMode": "generalPurpose", "CreationToken": token}
        rid = backup.start_restore_job(
            RecoveryPointArn=rp_arn, IamRoleArn=role_arn, Metadata=metadata,
            CopySourceTagsToRestoredResource=copy,
        )["RestoreJobId"]
        ctx.on_cleanup(lambda r=rid, t=token: _drop_restore(efs, backup, r, t, _end(ctx, 600.0)))
        assert isinstance(rid, str) and re.fullmatch(r"[0-9A-Za-z-]{1,128}", rid), (
            f"StartRestoreJob returned a RestoreJobId of unexpected form ({len(str(rid))} chars)")
        restores[copy] = (rid, token)

    created = {}
    for copy, (rid, token) in restores.items():
        rj = _poll(lambda r=rid: backup.describe_restore_job(RestoreJobId=r),
                   lambda j: j["Status"] in _JOB_END, f"the restore job (copy tags {copy})", end)
        assert rj["Status"] == "COMPLETED", (
            f"the restore with copy tags {copy} ended {rj['Status']!r}")
        found = _poll(lambda t=token: _file_systems(efs, t),
                      lambda f: bool(f) and f[0]["LifeCycleState"] == "available",
                      f"the file system restored with copy tags {copy}", end)
        assert len(found) == 1, f"{len(found)} file systems carry one restore's token"
        new = found[0]
        assert re.fullmatch(r"fs-[0-9a-f]{8,40}", new["FileSystemId"]), (
            "the restored file system id is not fs-<hex>")
        assert rj["CreatedResourceArn"] == new["FileSystemArn"], (
            "the restore job's CreatedResourceArn is not the file system its token names")
        assert new["FileSystemId"] != source_id, "the restore reused the source file system"
        assert new["PerformanceMode"] == "generalPurpose", (
            f"restored performance mode is {new['PerformanceMode']!r}")
        assert new["Encrypted"] is False, f"restored Encrypted is {new['Encrypted']!r}"
        created[copy] = _tag_map(efs, new["FileSystemId"])

    copied = created[True]
    assert copied.get("restore-origin") == marker and copied.get("sim2real") == CHECK, (
        f"the restore that copies tags lacks the source's tags; it has {sorted(copied)!r}")
    plain = created[False]
    assert "restore-origin" not in plain and "sim2real" not in plain, (
        f"the restore that does not copy tags still carries source tags {sorted(plain)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
