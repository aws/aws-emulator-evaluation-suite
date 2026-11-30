"""create-backup-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-backup-name-length-bounds-rejected"
GROUP = "backup-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name):
    """Delete ``name`` and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_backup(ddb, arn):
    """Delete one backup, waiting out a backup that is still being taken."""
    for attempt in range(8):
        try:
            ddb.delete_backup(BackupArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "BackupNotFoundException":
                return
            if code != "BackupInUseException" or attempt == 7:
                raise
        time.sleep(2 ** attempt)


def _first_backup(ddb, table, name):
    """CreateBackup, retried while a new table is still enabling backups (a documented retry-later)."""
    for attempt in range(8):
        try:
            return ddb.create_backup(TableName=table, BackupName=name)["BackupDetails"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 7:
                raise
        time.sleep(2 ** attempt)


def _backup_names(ddb, table):
    names = []
    kwargs = {"TableName": table}
    while True:
        page = ddb.list_backups(**kwargs)
        names.extend(b["BackupName"] for b in page.get("BackupSummaries", []))
        if not page.get("LastEvaluatedBackupArn"):
            return names
        kwargs["ExclusiveStartBackupArn"] = page["LastEvaluatedBackupArn"]


def _await_available(ddb, arn):
    deadline = time.monotonic() + 180
    while True:
        status = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"][
            "BackupStatus"]
        if status == "AVAILABLE":
            return
        assert status == "CREATING", f"the backup reached {status!r}, expected AVAILABLE"
        assert time.monotonic() < deadline, "the backup was still CREATING after 180 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBackup takes a name of exactly 3 and of exactly 255 characters, and refuses 2 and 256
    with a validation error that leaves no backup behind for the table.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bkname-")

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    shortest = "b3k"
    longest = ("sim2real-" + "n" * 255)[:255]
    made = {}
    for name in (shortest, longest):
        details = _first_backup(ddb, table, name)
        ctx.on_cleanup(lambda arn=details["BackupArn"]: _drop_backup(ddb, arn))
        assert details["BackupName"] == name, (
            f"a {len(name)}-character name came back as {len(details['BackupName'])} characters"
        )
        made[name] = details["BackupArn"]
    for arn in made.values():
        _await_available(ddb, arn)

    for name in ("b2", longest + "n"):
        got = _refusal(lambda n=name: unchecked.create_backup(TableName=table, BackupName=n))
        bound = "greater than or equal to 3" if len(name) < 3 else "less than or equal to 255"
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{name}' at 'backupName' failed to satisfy "
            f"constraint: Member must have length {bound}",
        )
        assert got == expected, (
            f"a {len(name)}-character backup name answered {got!r}, expected {expected!r}"
        )

    names = sorted(_backup_names(ddb, table))
    assert names == sorted(made), (
        f"ListBackups for the table holds {[len(n) for n in names]!r}-character names, "
        f"expected exactly the 3- and 255-character backups"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
