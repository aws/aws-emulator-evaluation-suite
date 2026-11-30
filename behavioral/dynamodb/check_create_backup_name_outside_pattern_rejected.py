"""create-backup-name-outside-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-backup-name-outside-pattern-rejected'
GROUP = 'backup-naming'
SERVICES = ['dynamodb']


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is a failure of its own."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateBackup was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )


def _drop_backup(ddb, arn: str) -> None:
    """Delete the backup, then poll DescribeBackup until it is no longer found."""
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise
    delay = 2.0
    for _ in range(10):
        try:
            status = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"][
                "BackupStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "BackupNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError(f"the backup was still {status!r} after its delete")


def _first_backup(ddb, table: str, name: str) -> dict:
    """CreateBackup, retried while a new table still reports its backups as being enabled."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ddb.create_backup(TableName=table, BackupName=name)["BackupDetails"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or (
                    attempt == 9):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _backup_names(ddb, table: str) -> list[str]:
    names: list[str] = []
    kwargs = {"TableName": table}
    while True:
        page = ddb.list_backups(**kwargs)
        names.extend(s["BackupName"] for s in page["BackupSummaries"])
        if "LastEvaluatedBackupArn" not in page:
            return names
        kwargs["ExclusiveStartBackupArn"] = page["LastEvaluatedBackupArn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBackup accepts a name of letters, digits, underscore, hyphen and dot, and refuses one
    holding a colon, which leaves no backup in the table's listing.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bkname-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    good = "orders_weekly-v1.0"
    made = _first_backup(ddb, table, good)
    arn = made["BackupArn"]
    ctx.on_cleanup(lambda a=arn: _drop_backup(ddb, a))
    assert made["BackupName"] == good, f"CreateBackup echoed name {made['BackupName']!r}"

    described = ddb.describe_backup(BackupArn=arn)["BackupDescription"]
    assert described["BackupDetails"]["BackupName"] == good, (
        f"DescribeBackup names the backup {described['BackupDetails']['BackupName']!r}"
    )
    assert described["SourceTableDetails"]["TableName"] == table, (
        "DescribeBackup names a different source table"
    )

    bad = "orders:weekly"
    got = _refusal(lambda: ddb.create_backup(TableName=table, BackupName=bad))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'backupName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    ), f"a backup name with a colon gave {got!r}"

    listed: list[str] = []
    delay = 1.0
    for _ in range(10):
        listed = _backup_names(ddb, table)
        if listed:
            break
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    assert listed == [good], (
        f"ListBackups for the table returned {listed!r}; only {good!r} should exist, "
        "the refused name must leave no backup"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
