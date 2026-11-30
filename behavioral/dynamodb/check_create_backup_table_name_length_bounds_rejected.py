"""create-backup-table-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-backup-table-name-length-bounds-rejected"
GROUP = "backup-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but should have been refused: {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    """Delete the table once it is settled and wait until it is gone."""
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _own_backups(ddb, table: str) -> dict:
    """Backup name -> ARN for every backup ListBackups reports for ``table``."""
    found, start = {}, None
    while True:
        kwargs = {"TableName": table}
        if start:
            kwargs["ExclusiveStartBackupArn"] = start
        page = ddb.list_backups(**kwargs)
        for s in page.get("BackupSummaries", []):
            found[s["BackupName"]] = s["BackupArn"]
        start = page.get("LastEvaluatedBackupArn")
        if not start:
            return found


def _create_backup(ddb, table: str, name: str) -> dict:
    """CreateBackup, waiting out the window after table creation while backups are being enabled."""
    for attempt in range(10):
        try:
            return ddb.create_backup(TableName=table, BackupName=name)["BackupDetails"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBackup refuses a 1025-character TableName at the 1024 bound and an empty one under the
    table-name rule, while the table's own name is backed up; the refusals add no backup.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bkname-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    too_long = "b" * 1025
    got = _refusal(lambda: ddb.create_backup(TableName=too_long, BackupName="sim2real-over"))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'tableName' failed to satisfy "
        "constraint: Member must have length less than or equal to 1024",
    ), f"a 1025-character TableName answered {got!r}"

    got = _refusal(lambda: unchecked.create_backup(TableName="", BackupName="sim2real-empty"))
    assert got == (
        "ValidationException",
        "2 validation errors detected: Value '' at 'tableName' failed to satisfy constraint: "
        "Member must have length greater than or equal to 3; Value '' at 'tableName' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    ), f"an empty TableName answered {got!r}"

    # Positive control: the same request naming the table that exists.
    backup_name = "sim2real-control"
    made = _create_backup(ddb, table, backup_name)
    arn = made["BackupArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: ddb.delete_backup(BackupArn=a), "BackupNotFoundException"))
    assert made["BackupName"] == backup_name, f"the backup was named {made['BackupName']!r}"

    deadline = time.monotonic() + 120
    listed = _own_backups(ddb, table)
    while backup_name not in listed:
        assert time.monotonic() < deadline, f"ListBackups never showed the control backup: {listed!r}"
        time.sleep(3)
        listed = _own_backups(ddb, table)
    assert listed == {backup_name: arn}, (
        f"expected only the control backup on the table, ListBackups reported {sorted(listed)!r}"
    )
    described = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]
    while described["BackupStatus"] != "AVAILABLE":
        assert time.monotonic() < deadline, f"the control backup stayed {described['BackupStatus']!r}"
        time.sleep(3)
        described = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]
    assert described["BackupName"] == backup_name, f"DescribeBackup named {described['BackupName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
