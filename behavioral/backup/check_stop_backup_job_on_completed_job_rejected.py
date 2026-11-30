"""stop-backup-job-on-completed-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-backup-job-on-completed-job-rejected"
GROUP = "state-machine"
SERVICES = ["backup"]

_BACKUP_POLICY = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
_TAG = {"sim2real": CHECK}
# An on-demand DynamoDB backup under full AWS Backup management takes several minutes to finish.
_JOB_BUDGET_S = 1500
# Teardown waits share the suite cleanup budget, so the job settle is bounded well below it.
_SETTLE_BUDGET_S = 480
_TERMINAL = ("COMPLETED", "ABORTED", "FAILED", "EXPIRED", "PARTIAL")



def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(observe, done, what: str, *, budget_s: float):
    """Read ``observe()`` until ``done(value)``, backing off from 2 s to 30 s between reads."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = observe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-bkstop-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BACKUP_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BACKUP_POLICY), "NoSuchEntity"))
    return arn


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-behav-bkstop-")
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    _wait(lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", "table ACTIVE", budget_s=120)
    ddb.put_item(TableName=name, Item={"pk": {"S": "row-1"}, "note": {"S": "kept"}})
    return arn


def _drop_vault(backup, vault: str) -> None:
    """Delete every recovery point in ``vault``, wait until it is empty, then delete it."""
    def points():
        pages = backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
            BackupVaultName=vault)
        return [p for page in pages for p in page["RecoveryPoints"]]

    for point in points():
        if point["Status"] != "DELETING":
            try:
                backup.delete_recovery_point(BackupVaultName=vault,
                                             RecoveryPointArn=point["RecoveryPointArn"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    _wait(points, lambda found: found == [], f"vault {vault} empty", budget_s=360)
    try:
        backup.delete_backup_vault(BackupVaultName=vault)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settle_job(backup, job_id: str) -> None:
    """Wait for the job to reach a terminal state so its recovery point can be deleted."""
    _wait(lambda: backup.describe_backup_job(BackupJobId=job_id)["State"],
          lambda s: s in _TERMINAL, "backup job terminal state", budget_s=_SETTLE_BUDGET_S)


def _start_job(backup, vault: str, table_arn: str, role_arn: str) -> str:
    """StartBackupJob, retrying only while the new role is not yet assumable (bounded)."""
    for attempt in range(10):
        try:
            return backup.start_backup_job(BackupVaultName=vault, ResourceArn=table_arn,
                                           IamRoleArn=role_arn)["BackupJobId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "IAM Role" not in err.get(
                    "Message", ""):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the new backup role was never accepted by StartBackupJob")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """StopBackupJob on a backup job that already COMPLETED is refused with InvalidRequestException,
    and the job and its recovery point stay COMPLETED: a finished backup cannot be cancelled.
    """
    backup = ctx.client("backup")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")

    role_arn = _make_role(ctx, iam)
    table_arn = _make_table(ctx, ddb)
    vault = ctx.unique_name("sim2real-behav-bkstop-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags=_TAG)
    ctx.on_cleanup(lambda: _drop_vault(backup, vault))

    job_id = _start_job(backup, vault, table_arn, role_arn)
    ctx.on_cleanup(lambda: _settle_job(backup, job_id))

    job = _wait(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _TERMINAL, "backup job terminal state",
                budget_s=min(_JOB_BUDGET_S, _wait_budget(ctx, 120)))
    assert job["State"] == "COMPLETED", (
        f"the on-demand table backup ended {job['State']!r} ({job.get('StatusMessage')!r}), "
        "expected COMPLETED"
    )
    point_arn = job["RecoveryPointArn"]

    got = _refusal(lambda: backup.stop_backup_job(BackupJobId=job_id))
    expected = ("InvalidRequestException", "Cannot update the backup job to ABORTING state")
    assert got == expected, f"stopping a COMPLETED job: expected {expected!r}, got {got!r}"

    after = backup.describe_backup_job(BackupJobId=job_id)
    assert after["State"] == "COMPLETED", (
        f"the refused stop moved the job to {after['State']!r}; it must stay COMPLETED"
    )
    point = backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=point_arn)
    assert point["Status"] == "COMPLETED", (
        f"the refused stop left the recovery point {point['Status']!r}, expected COMPLETED"
    )
    listed = [p["RecoveryPointArn"]
              for page in backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
                  BackupVaultName=vault)
              for p in page["RecoveryPoints"]]
    assert listed == [point_arn], (
        f"the vault lists {len(listed)} recovery point(s) after the refused stop, expected exactly "
        "the one the job made"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
