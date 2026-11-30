"""list-backups-limit-outside-1-to-100-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-backups-limit-outside-1-to-100-rejected"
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


def _available(ddb, arn: str, deadline: float) -> None:
    status = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]["BackupStatus"]
    while status != "AVAILABLE":
        assert time.monotonic() < deadline, f"a backup stayed {status!r}"
        time.sleep(3)
        status = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]["BackupStatus"]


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
    """ListBackups refuses a Limit of 0 or 101 with a ValidationException naming the bound; Limit 1
    pages one backup at a time and Limit 100 returns both of the table's backups at once.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bklimit-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    arns = set()
    for label in ("first", "second"):
        arn = _create_backup(ddb, table, f"sim2real-{label}")["BackupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ddb.delete_backup(BackupArn=a), "BackupNotFoundException"))
        arns.add(arn)
    deadline = time.monotonic() + 150
    for arn in sorted(arns):
        _available(ddb, arn, deadline)

    got = _refusal(lambda: ddb.list_backups(TableName=table, Limit=101))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '101' at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 100",
    ), f"Limit 101 answered {got!r}"
    got = _refusal(lambda: unchecked.list_backups(TableName=table, Limit=0))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'limit' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"Limit 0 answered {got!r}"

    # Positive controls at the bounds themselves.
    whole = ddb.list_backups(TableName=table, Limit=100)
    seen = {s["BackupArn"] for s in whole.get("BackupSummaries", [])}
    while seen != arns:
        assert time.monotonic() < deadline, f"Limit 100 listed {len(seen)} of the 2 backups"
        time.sleep(3)
        whole = ddb.list_backups(TableName=table, Limit=100)
        seen = {s["BackupArn"] for s in whole.get("BackupSummaries", [])}

    first = ddb.list_backups(TableName=table, Limit=1)
    page_one = [s["BackupArn"] for s in first.get("BackupSummaries", [])]
    assert len(page_one) == 1, f"Limit 1 returned {len(page_one)} summaries"
    assert first.get("LastEvaluatedBackupArn") == page_one[0], (
        "Limit 1 did not report its one backup as LastEvaluatedBackupArn"
    )
    second = ddb.list_backups(TableName=table, Limit=1, ExclusiveStartBackupArn=page_one[0])
    page_two = [s["BackupArn"] for s in second.get("BackupSummaries", [])]
    assert len(page_two) == 1, f"the second Limit 1 page returned {len(page_two)} summaries"
    assert set(page_one + page_two) == arns, "the two Limit 1 pages did not cover both backups"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
