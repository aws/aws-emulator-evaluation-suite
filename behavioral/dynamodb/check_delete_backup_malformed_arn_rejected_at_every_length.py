"""delete-backup-malformed-arn-rejected-at-every-length."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-backup-malformed-arn-rejected-at-every-length"
GROUP = "backup"
SERVICES = ["dynamodb"]

ARN_MIN = 37
ARN_MAX = 1024


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Cleanup wrapper: the listed codes mean already gone, any other error propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _backup_status(ddb, arn: str) -> str:
    desc = ddb.describe_backup(BackupArn=arn)["BackupDescription"]
    return desc["BackupDetails"]["BackupStatus"]


def _await_available(ddb, arn: str) -> None:
    """On-demand backups start CREATING; DeleteBackup needs one that has settled."""
    status = None
    for attempt in range(40):
        status = _backup_status(ddb, arn)
        if status == "AVAILABLE":
            return
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"backup never became AVAILABLE; last status {status!r}")


def _take_backup(ddb, table: str) -> str:
    """A freshly ACTIVE table answers ContinuousBackupsUnavailable until backups are enabled."""
    for attempt in range(10):
        try:
            made = ddb.create_backup(TableName=table, BackupName=table)
            return made["BackupDetails"]["BackupArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
        time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError(f"backups never became available on {table!r} after 10 attempts")


def _padded(stem: str, length: int) -> str:
    """An ARN-shaped string of exactly ``length`` characters."""
    assert len(stem) < length, f"stem of {len(stem)} chars does not fit in {length}"
    return stem + "0" * (length - len(stem))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteBackup answers a malformed BackupArn with the same format refusal on both sides of
    its 37 and 1024 length bounds, a well-formed unknown ARN with not-found, and keeps the backup.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bkarn-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    ddb.put_item(TableName=table, Item={"id": {"S": "row-1"}, "n": {"N": "7"}})

    backup_arn = _take_backup(ddb, table)
    ctx.on_cleanup(
        _guarded(lambda: ddb.delete_backup(BackupArn=backup_arn), "BackupNotFoundException")
    )
    _await_available(ddb, backup_arn)

    stem = "arn:aws:dynamodb:" + ctx.region + ":"
    too_short = _padded(stem, ARN_MIN - 1)
    shortest = _padded(stem, ARN_MIN)
    longest = _padded(stem, ARN_MAX)
    too_long = _padded(stem, ARN_MAX + 1)

    answers = {
        len(arn): _refusal(lambda arn=arn: unchecked.delete_backup(BackupArn=arn))
        for arn in (too_short, shortest, longest, too_long)
    }
    malformed = ("ValidationException", "Invalid Backup ARN")
    want = {n: malformed for n in answers}
    assert answers == want, f"malformed BackupArn answers by length were {answers!r}, expected {want!r}"

    # A well-formed ARN naming a backup id that was never minted passes the format check.
    prefix, _, minted = backup_arn.rpartition("/backup/")
    assert prefix and minted, f"BackupArn of {len(backup_arn)} chars has no '/backup/' segment"
    phantom = f"{prefix}/backup/01000000000000-0000abcd"
    got = _refusal(lambda: ddb.delete_backup(BackupArn=phantom))
    want = ("BackupNotFoundException", f"Backup not found: {phantom}")
    assert got == want, f"deleting a never-minted backup id answered {got!r}, expected {want!r}"

    status = _backup_status(ddb, backup_arn)
    assert status == "AVAILABLE", f"after the refused deletes the backup is {status!r}"

    gone = ddb.delete_backup(BackupArn=backup_arn)["BackupDescription"]["BackupDetails"]
    assert gone["BackupStatus"] == "DELETED", f"deleting the real backup reported {gone!r}"
    got = _refusal(lambda: ddb.describe_backup(BackupArn=backup_arn))
    want = ("BackupNotFoundException", f"Backup not found: {backup_arn}")
    assert got == want, f"describing the deleted backup gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
