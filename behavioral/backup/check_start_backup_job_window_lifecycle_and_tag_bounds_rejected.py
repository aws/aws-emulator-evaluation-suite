"""start-backup-job-window-lifecycle-and-tag-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-backup-job-window-lifecycle-and-tag-bounds-rejected"
GROUP = "parameter-bounds"
SERVICES = ["backup"]

_MANAGED = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
_ROLE_PENDING = {
    "IAM Role does not have sufficient permissions to execute the backup",
    "IAM Role cannot be assumed by AWS Backup",
}
_INVALID = "InvalidParameterValueException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stop_and_settle(backup, job_id: str) -> None:
    """Stop a job a target wrongly accepted and wait until it has ended."""
    deadline = time.monotonic() + 600
    while backup.describe_backup_job(BackupJobId=job_id)["State"] not in ("COMPLETED", "FAILED", "ABORTED", "EXPIRED"):
        try:
            backup.stop_backup_job(BackupJobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"accepted backup job {job_id!r} did not end after a stop")
        time.sleep(2)


def _refused(ctx, backup, request: dict) -> tuple[str, str]:
    """(code, message) StartBackupJob refuses ``request`` with, waiting out a new role's
    propagation; an acceptance is stopped and fails the check."""
    for attempt in range(8):
        try:
            accepted = backup.start_backup_job(**request)
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            if message in _ROLE_PENDING and attempt < 7:
                time.sleep(2 ** min(attempt, 3))
                continue
            return code, message
        ctx.on_cleanup(lambda jid=accepted["BackupJobId"]: _stop_and_settle(backup, jid))
        raise AssertionError(f"expected StartBackupJob to be refused, but it started {accepted!r}")
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup",
    "plane:control",
)
def run(ctx) -> None:
    """StartBackupJob refuses a start window under 60 minutes, a completion window less than 60
    minutes past it, a cold-storage lifecycle under 90 days and a reserved aws: tag key.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_StartBackupJob.html
    """
    backup = ctx.client("backup")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")

    vault = ctx.unique_name("sim2real-behav-bounds-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=vault), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-behav-bounds-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_MANAGED)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_MANAGED), "NoSuchEntity"))

    table = ctx.unique_name("sim2real-behav-bounds-tbl-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    base = {"BackupVaultName": vault, "ResourceArn": table_arn, "IamRoleArn": role_arn}

    got = _refused(ctx, backup, dict(base, StartWindowMinutes=59))
    expected = (_INVALID, "StartWindowMinutes parameter is below minimum value. StartWindowMinutes minimum value is: 60 minutes")
    assert got == expected, f"a 59-minute start window gave {got!r}, expected {expected!r}"

    got = _refused(ctx, backup, dict(base, StartWindowMinutes=60, CompleteWindowMinutes=119))
    expected = (_INVALID, "CompleteWindowMinutes must be at least 60 minutes greater than StartWindowMinutes")
    assert got == expected, f"a completion window 59 minutes past the start gave {got!r}, expected {expected!r}"

    got = _refused(ctx, backup, dict(base, Lifecycle={"MoveToColdStorageAfterDays": 1, "DeleteAfterDays": 90}))
    expected = (_INVALID, "Invalid lifecycle. DeleteAfterDays cannot be less than 90 days apart from MoveToColdStorageAfterDays")
    assert got == expected, f"deletion 89 days after the cold transition gave {got!r}, expected {expected!r}"

    got = _refused(ctx, backup, dict(base, RecoveryPointTags={"aws:origin": "check"}))
    expected = (_INVALID, 'Invalid tag key, tag keys must not contain reserved prefix "aws:"')
    assert got == expected, f"a recovery point tag key under aws: gave {got!r}, expected {expected!r}"

    jobs = backup.list_backup_jobs(ByBackupVaultName=vault)["BackupJobs"]
    assert jobs == [], f"refused requests left {len(jobs)} backup job(s) in the vault: {jobs!r}"
    points = backup.list_recovery_points_by_backup_vault(BackupVaultName=vault)["RecoveryPoints"]
    assert points == [], f"refused requests left {len(points)} recovery point(s) in the vault"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
