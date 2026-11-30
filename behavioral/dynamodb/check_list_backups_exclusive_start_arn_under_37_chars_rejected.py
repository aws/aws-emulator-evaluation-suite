"""list-backups-exclusive-start-arn-under-37-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-backups-exclusive-start-arn-under-37-chars-rejected"
GROUP = "backup-listing"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _drop_table(ddb, name):
    """Delete ``name`` and wait until it is gone; only its not-found code counts as done."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _drop_backup(ddb, arn):
    """Delete backup ``arn``; a backup already gone is fine, anything else raises."""
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _take_backup(ddb, table):
    """CreateBackup, retried while a new table answers that backups are still being enabled."""
    pause = 2.0
    for attempt in range(8):
        try:
            made = ddb.create_backup(TableName=table, BackupName=f"{table}-snap")
            return made["BackupDetails"]["BackupArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("CreateBackup retry loop ended without a result")


def _backup_arns(ddb, table, **extra):
    """Every backup ARN ListBackups reports for ``table``, following LastEvaluatedBackupArn."""
    arns, kwargs = [], {"TableName": table, **extra}
    for _ in range(20):
        page = ddb.list_backups(**kwargs)
        arns += [b["BackupArn"] for b in page.get("BackupSummaries", [])]
        token = page.get("LastEvaluatedBackupArn")
        if not token:
            return arns
        kwargs["ExclusiveStartBackupArn"] = token
    raise AssertionError(f"ListBackups kept paging past 20 pages for one table: {arns!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBackups resumes after a real backup ARN given as ExclusiveStartBackupArn, but refuses a
    36-character value, one under the 37-character minimum, before reading any backup.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-lbarn-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    backup_arn = _take_backup(ddb, table)
    ctx.on_cleanup(lambda a=backup_arn: _drop_backup(ddb, a))

    # The new backup is listed once it is AVAILABLE; poll for that terminal state.
    deadline, pause = time.monotonic() + 240, 1.0
    while True:
        status = ddb.describe_backup(BackupArn=backup_arn)["BackupDescription"][
            "BackupDetails"
        ]["BackupStatus"]
        if status == "AVAILABLE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"backup stayed {status!r} past the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    deadline, pause = time.monotonic() + 120, 1.0
    while True:
        listed = _backup_arns(ddb, table)
        if backup_arn in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListBackups never listed the table's backup; saw {len(listed)}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert listed == [backup_arn], f"the table has one backup, ListBackups listed {len(listed)}"

    after = ddb.list_backups(TableName=table, ExclusiveStartBackupArn=backup_arn)
    assert after.get("BackupSummaries") == [], (
        f"resuming after the only backup returned {len(after.get('BackupSummaries') or [])} more"
    )
    assert "LastEvaluatedBackupArn" not in after, "resuming after the only backup returned a token"

    short = "s" * 36
    # The SDK would stop a 36-character value before sending it; the service's refusal is graded.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    got = _refusal(lambda: raw.list_backups(TableName=table, ExclusiveStartBackupArn=short))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{short}' at 'exclusiveStartBackupArn' failed to "
        "satisfy constraint: Member must have length greater than or equal to 37",
    )
    assert got == want, f"a 36-character start ARN: expected {want!r}, got {got!r}"

    assert _backup_arns(ddb, table) == [backup_arn], "the refused listing changed the backups listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
