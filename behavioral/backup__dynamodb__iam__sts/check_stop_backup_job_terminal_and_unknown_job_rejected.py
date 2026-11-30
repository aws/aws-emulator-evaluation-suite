"""stop-backup-job-terminal-and-unknown-job-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-backup-job-terminal-and-unknown-job-rejected"
GROUP = "job-lifecycle"
SERVICES = ["backup", "dynamodb", "iam", "sts"]

_NON_TERMINAL = {"CREATED", "PENDING", "RUNNING", "ABORTING"}
_TERMINAL = {"ABORTED", "COMPLETED", "FAILED", "EXPIRED", "PARTIAL"}

_SERVICE_ROLE_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"

_TERMINAL_JOB_REFUSED = ("InvalidRequestException", "Cannot update the backup job to ABORTING state")
_UNKNOWN_JOB_REFUSED = ("ResourceNotFoundException", "BackupJob not found")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only the resource's own
    not_found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn()`` is refused with exactly ``(code, message)``; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        got_code = exc.response["Error"]["Code"]
        got_message = exc.response["Error"].get("Message")
        assert (got_code, got_message) == (code, message), (
            f"expected ({code!r}, {message!r}), got ({got_code!r}, {got_message!r})"
        )
        return
    raise AssertionError(f"expected the call to be refused with {code}, but it succeeded: {result!r}")


def _poll_until(observe, targets: set, timeout_s: float, interval_s: float):
    """Poll ``observe()`` until its result is in ``targets``; raise naming the last value seen."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = observe()
        if last in targets:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"never reached one of {sorted(targets)}; last observed {last!r}")


def _create_table(ctx, dynamodb) -> str:
    name = ctx.unique_name("sim2real-backup-stopjob-tbl-")
    dynamodb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(_teardown(lambda: dynamodb.delete_table(TableName=name), "ResourceNotFoundException"))
    dynamodb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    return dynamodb.describe_table(TableName=name)["Table"]["TableArn"]


def _create_vault(ctx, backup) -> str:
    name = ctx.unique_name("sim2real-backup-stopjob-vault-")
    backup.create_backup_vault(BackupVaultName=name)
    ctx.on_cleanup(lambda: _delete_vault(backup, name))
    return name


def _delete_vault(backup, name: str, timeout_s: float = 120.0, interval_s: float = 5.0) -> None:
    """Delete every recovery point in the vault, then the vault; a point left over from an
    aborted job may still be settling, so this retries both calls to a bounded deadline."""
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        for rp in backup.list_recovery_points_by_backup_vault(BackupVaultName=name)["RecoveryPoints"]:
            if rp.get("Status") in ("CREATING", "DELETING"):
                continue
            try:
                backup.delete_recovery_point(
                    BackupVaultName=name, RecoveryPointArn=rp["RecoveryPointArn"]
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        try:
            backup.delete_backup_vault(BackupVaultName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException":
                raise
            last_exc = exc
        time.sleep(interval_s)
    raise AssertionError(f"vault {name!r} still not deletable after {timeout_s}s: {last_exc}")


def _create_backup_service_role(ctx, iam) -> str:
    """A role trusted by backup.amazonaws.com, carrying the AWS-managed policy the service
    needs to actually run a DynamoDB backup job (not the permission under test)."""
    name = ctx.unique_name("sim2real-backup-stopjob-svcrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_SERVICE_ROLE_POLICY_ARN)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SERVICE_ROLE_POLICY_ARN), "NoSuchEntity"))
    return role_arn


def _start_backup_job_with_role_retry(backup, vault: str, resource_arn: str, role_arn: str,
                                       timeout_s: float = 120.0, interval_s: float = 5.0) -> str:
    """A freshly attached service-role policy is not always immediately usable by AWS Backup;
    retry StartBackupJob until the role is accepted."""
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return backup.start_backup_job(
                BackupVaultName=vault, ResourceArn=resource_arn, IamRoleArn=role_arn
            )["BackupJobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last_exc = exc
            time.sleep(interval_s)
    raise AssertionError(f"StartBackupJob role never accepted within {timeout_s}s: {last_exc}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopBackupJob on a job already ABORTED fails InvalidRequestException, and on a job id
    never minted fails ResourceNotFoundException; the identical call against the same job
    while it was still active had succeeded and left it ABORTED.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/API_StopBackupJob.html
    """
    dynamodb = ctx.client("dynamodb")
    backup = ctx.client("backup")
    iam = ctx.client("iam")

    table_arn = _create_table(ctx, dynamodb)
    vault_name = _create_vault(ctx, backup)
    service_role_arn = _create_backup_service_role(ctx, iam)

    job_id = _start_backup_job_with_role_retry(backup, vault_name, table_arn, service_role_arn)
    ctx.on_cleanup(_teardown(lambda: backup.stop_backup_job(BackupJobId=job_id), "InvalidRequestException"))

    # Stop the job on the first read that shows it still active, before it can complete.
    first_state = backup.describe_backup_job(BackupJobId=job_id)["State"]
    assert first_state in _NON_TERMINAL, (
        f"expected the just-started job in one of {sorted(_NON_TERMINAL)}, got {first_state!r}"
    )
    backup.stop_backup_job(BackupJobId=job_id)

    final_state = _poll_until(
        lambda: backup.describe_backup_job(BackupJobId=job_id)["State"], _TERMINAL,
        timeout_s=30.0, interval_s=1.0,
    )
    assert final_state == "ABORTED", f"stopping the active job should terminate it ABORTED, got {final_state!r}"
    stopped = backup.describe_backup_job(BackupJobId=job_id)
    assert stopped["StatusMessage"] == "Backup job was stopped by user.", (
        f"expected the stopped job's status message to confirm a user stop, got {stopped['StatusMessage']!r}"
    )

    expect_error(lambda: backup.stop_backup_job(BackupJobId=job_id), *_TERMINAL_JOB_REFUSED)
    unchanged = backup.describe_backup_job(BackupJobId=job_id)["State"]
    assert unchanged == "ABORTED", f"the refused stop must leave the job's state unchanged, got {unchanged!r}"

    unknown_job_id = str(uuid.uuid4())
    expect_error(lambda: backup.stop_backup_job(BackupJobId=unknown_job_id), *_UNKNOWN_JOB_REFUSED)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
