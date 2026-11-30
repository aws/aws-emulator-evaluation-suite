"""list-backups-lowercase-backup-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-backups-lowercase-backup-type-rejected"
GROUP = "backups"
SERVICES = ["dynamodb"]


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop(ddb, name: str) -> None:
    """Delete one table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_backup(ddb, arn: str) -> None:
    """Delete one on-demand backup; a backup already gone counts as deleted."""
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _until_active(ddb, name: str) -> None:
    """Poll DescribeTable until the table is ACTIVE; raise with the last status otherwise."""
    status = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


def _create_backup(ddb, table: str) -> str:
    """Take an on-demand backup, waiting out the table's backup enablement right after creation."""
    for attempt in range(8):
        try:
            return ddb.create_backup(TableName=table, BackupName=f"{table}-bk")[
                "BackupDetails"]["BackupArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
            last = exc
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"CreateBackup still refused after backup enablement waits: {last!r}")


def _listed(ddb, table: str, backup_type: str) -> set[str]:
    """Every backup ARN ListBackups returns for ``table`` under ``backup_type``, all pages."""
    arns: set[str] = set()
    kwargs = {"TableName": table, "BackupType": backup_type}
    while True:
        page = ddb.list_backups(**kwargs)
        arns.update(b["BackupArn"] for b in page.get("BackupSummaries", []))
        if not page.get("LastEvaluatedBackupArn"):
            return arns
        kwargs["ExclusiveStartBackupArn"] = page["LastEvaluatedBackupArn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBackups finds a table's on-demand backup under BackupType USER and ALL, not SYSTEM,
    and refuses the lowercase spelling 'user' with ValidationException instead of folding case.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bktype-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name))
    _until_active(ddb, table)

    arn = _create_backup(ddb, table)
    ctx.on_cleanup(lambda a=arn: _drop_backup(ddb, a))

    status = None
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        status = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"][
            "BackupStatus"]
        if status == "AVAILABLE":
            break
        time.sleep(2)
    assert status == "AVAILABLE", f"backup never became AVAILABLE; last status {status!r}"

    user = set()
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        user = _listed(ddb, table, "USER")
        if arn in user:
            break
        time.sleep(2)
    assert user == {arn}, f"BackupType USER listed {len(user)} backup(s); own backup present: {arn in user}"
    everything = _listed(ddb, table, "ALL")
    assert arn in everything, f"BackupType ALL omitted the on-demand backup; {len(everything)} listed"
    system = _listed(ddb, table, "SYSTEM")
    assert arn not in system, "BackupType SYSTEM listed the on-demand backup"

    got = _refusal(lambda: ddb.list_backups(TableName=table, BackupType="user"))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'user' at 'backupType' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ALL, AWS_BACKUP, USER, SYSTEM]",
    )
    assert got == expected, f"BackupType 'user': expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
