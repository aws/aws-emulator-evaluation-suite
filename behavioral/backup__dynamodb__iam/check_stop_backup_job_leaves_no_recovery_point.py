"""stop-backup-job-leaves-no-recovery-point."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stop-backup-job-leaves-no-recovery-point"
GROUP = "lifecycle"
SERVICES = ["backup", "dynamodb", "iam"]

_RP_NOT_FOUND = ("ResourceNotFoundException", "Cannot find recovery point")


@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StopBackupJob called right after StartBackupJob returns 200 and the job settles in
    ABORTED; the vault never gains the job's recovery point, even after a second,
    unstopped job on the same resource completes and its own point does land."""
    backup = ctx.client("backup")

    role_arn = _create_backup_role(ctx)
    table_arn = _create_table(ctx)
    vault_name = _create_vault(ctx)

    job1_id = _start_backup_job_with_role_retry(ctx, vault_name, table_arn, role_arn)
    ctx.on_cleanup(lambda: _tolerant_stop(backup, job1_id))

    stop_resp = backup.stop_backup_job(BackupJobId=job1_id)
    assert stop_resp["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"expected StopBackupJob to return 200, got {stop_resp['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    job1_final = _poll_job_terminal(ctx, job1_id)
    assert job1_final["State"] == "ABORTED", (
        f"expected the stopped job to settle in ABORTED, got {job1_final['State']!r}: "
        f"{job1_final.get('StatusMessage')!r}"
    )
    assert job1_final["StatusMessage"] == "Backup job was stopped by user.", (
        f"expected the ABORTED job's StatusMessage to read 'Backup job was stopped by user.', "
        f"got {job1_final.get('StatusMessage')!r}"
    )
    job1_rp_arn = job1_final["RecoveryPointArn"]

    # Positive control: a second, un-stopped job on the same resource and vault runs to
    # COMPLETED and its recovery point does land, proving the listing below is live.
    job2_final = _run_backup_job_to_completion(ctx, vault_name, table_arn, role_arn)
    assert job2_final["State"] == "COMPLETED", (
        f"expected the positive-control job to reach COMPLETED, got {job2_final['State']!r}: "
        f"{job2_final.get('StatusMessage')!r}"
    )
    job2_rp_arn = job2_final["RecoveryPointArn"]
    assert job2_rp_arn != job1_rp_arn, (
        f"the positive control's recovery point {job2_rp_arn!r} must differ from the "
        f"stopped job's {job1_rp_arn!r}"
    )

    points = backup.list_recovery_points_by_backup_vault(BackupVaultName=vault_name)["RecoveryPoints"]
    point_arns = [p["RecoveryPointArn"] for p in points]
    assert point_arns == [job2_rp_arn], (
        f"expected the vault to hold only the completed job's recovery point {job2_rp_arn!r}, "
        f"got {point_arns!r} (the stopped job's {job1_rp_arn!r} must never appear)"
    )

    _expect_error(
        lambda: backup.describe_recovery_point(BackupVaultName=vault_name, RecoveryPointArn=job1_rp_arn),
        *_RP_NOT_FOUND,
    )

    vault = backup.describe_backup_vault(BackupVaultName=vault_name)
    assert vault["NumberOfRecoveryPoints"] == 1, (
        f"expected the vault to report exactly 1 recovery point, got {vault['NumberOfRecoveryPoints']!r}"
    )


def _budget_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _expect_error(fn, code, message):
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        assert err.get("Code") == code and err.get("Message", "") == message, (
            f"expected {code}/{message!r}, got {err.get('Code')!r}/{err.get('Message')!r}"
        )
        return
    raise AssertionError(f"expected {code}/{message!r} to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_TERMINAL_JOB_STATES = ("COMPLETED", "ABORTED", "FAILED", "EXPIRED")


def _tolerant_stop(backup, job_id):
    """Stop a job this check started unless it is already terminal; only not-found is swallowed."""
    try:
        if backup.describe_backup_job(BackupJobId=job_id)["State"] in _TERMINAL_JOB_STATES:
            return
        backup.stop_backup_job(BackupJobId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_backup_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-bkp-stop-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn), "NoSuchEntity"))
    return role_arn


def _create_table(ctx):
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-behav-bkp-stop-tbl-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _create_vault(ctx):
    backup = ctx.client("backup")
    name = ctx.unique_name("sim2real-behav-bkp-stop-vault-")
    backup.create_backup_vault(BackupVaultName=name)
    ctx.on_cleanup(lambda: _empty_and_delete_vault(backup, name))
    return name


def _empty_and_delete_vault(backup, name, timeout_s=600, interval_s=10):
    """Delete every recovery point the vault still holds (DeleteRecoveryPoint is itself
    asynchronous) and retry the vault delete until the vault is actually empty."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            backup.delete_backup_vault(BackupVaultName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException":
                raise
        for rp in backup.list_recovery_points_by_backup_vault(BackupVaultName=name)["RecoveryPoints"]:
            if rp.get("Status") == "DELETING":
                continue
            _teardown(
                lambda arn=rp["RecoveryPointArn"]: backup.delete_recovery_point(
                    BackupVaultName=name, RecoveryPointArn=arn
                ),
                "ResourceNotFoundException",
            )()
        time.sleep(interval_s)
    raise AssertionError(f"could not empty and delete vault {name} within {timeout_s}s")


def _start_backup_job_with_role_retry(ctx, vault_name, resource_arn, role_arn, timeout_s=120, interval_s=5):
    """A freshly-created IAM role is not always immediately usable by the AWS Backup service;
    retry StartBackupJob on the transient permission-propagation error until it clears."""
    backup = ctx.client("backup")
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return backup.start_backup_job(
                BackupVaultName=vault_name, ResourceArn=resource_arn, IamRoleArn=role_arn
            )["BackupJobId"]
        except ClientError as err:
            code = err.response["Error"]["Code"]
            msg = err.response["Error"].get("Message", "")
            if code == "InvalidParameterValueException" and "permission" in msg.lower():
                last_err = err
                time.sleep(interval_s)
                continue
            raise
    raise AssertionError(f"StartBackupJob role permissions never propagated within {timeout_s}s: {last_err}")


def _run_backup_job_to_completion(ctx, vault_name, table_arn, role_arn, warmup_timeout_s=600):
    """A freshly created DynamoDB table needs a brief AWS-side warm-up before AWS Backup can
    read it: a job can go FAILED with StatusMessage 'Backups are being enabled for the
    table ... Please retry later.' Retry the whole start+wait cycle on that exact,
    named condition only; any other terminal state fails immediately."""
    backup = ctx.client("backup")
    deadline = time.monotonic() + _budget_s(ctx, warmup_timeout_s)
    while True:
        job_id = _start_backup_job_with_role_retry(ctx, vault_name, table_arn, role_arn)
        ctx.on_cleanup(lambda j=job_id: _tolerant_stop(backup, j))
        final = _poll_job_terminal(ctx, job_id)
        message = final.get("StatusMessage") or ""
        if final["State"] == "FAILED" and "being enabled" in message and time.monotonic() < deadline:
            continue
        return final


def _poll_job_terminal(ctx, job_id, timeout_s=1200, interval_s=5):
    backup = ctx.client("backup")
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    last_state = None
    resp = None
    while time.monotonic() < deadline:
        resp = backup.describe_backup_job(BackupJobId=job_id)
        last_state = resp["State"]
        if last_state in _TERMINAL_JOB_STATES:
            return resp
        time.sleep(interval_s)
    if _budget_spent(ctx):
        raise TimeoutError(f"backup job {job_id}: the run budget ended first; not graded")
    raise AssertionError(f"backup job {job_id} did not reach a terminal state within {timeout_s}s (last {last_state})")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
