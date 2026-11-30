"""backup-by-table-arn-describes-source-table."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'backup-by-table-arn-describes-source-table'
GROUP = 'backups'
SERVICES = ['dynamodb']

BACKUP_WAIT_S = 300


def _not_found(fn) -> tuple[str, str]:
    """(code, message) of the refusal; a call that answers raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the backup to be gone, it was described as {answer!r}")


def _destroy_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _available(ddb, arn: str, deadline: float) -> dict:
    while True:
        desc = ddb.describe_backup(BackupArn=arn)["BackupDescription"]
        if desc["BackupDetails"]["BackupStatus"] == "AVAILABLE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"backup stayed {desc['BackupDetails']['BackupStatus']!r}")
        time.sleep(2)


def _destroy_backup(ddb, arn: str) -> None:
    """Deletes once the backup is no longer being written; a backup already gone is fine."""
    try:
        _available(ddb, arn, time.monotonic() + 60)
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _start_backup(ddb, table_arn: str, name: str) -> dict:
    """CreateBackup, waiting out the retry-later answer a newly created table gives."""
    for attempt in range(8):
        try:
            return ddb.create_backup(TableName=table_arn, BackupName=name)["BackupDetails"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
            if attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A backup requested with the table's ARN is described with the name it was given and
    the source table's name, ARN, id, key schema and billing mode, and is gone once deleted.
    """
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + BACKUP_WAIT_S
    table = ctx.unique_name("sim2real-bkarn-")
    backup_name = ctx.unique_name("sim2real-bk.arn_")
    key_schema = [
        {"AttributeName": "tenant", "KeyType": "HASH"},
        {"AttributeName": "seq", "KeyType": "RANGE"},
    ]

    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "tenant", "AttributeType": "S"},
            {"AttributeName": "seq", "AttributeType": "N"},
        ],
        KeySchema=key_schema,
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _destroy_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    source = ddb.describe_table(TableName=table)["Table"]
    table_arn = created["TableArn"]

    details = _start_backup(ddb, table_arn, backup_name)
    backup_arn = details["BackupArn"]
    ctx.on_cleanup(lambda arn=backup_arn: _destroy_backup(ddb, arn))
    assert backup_arn.startswith(f"{table_arn}/backup/"), (
        f"backup ARN of {len(backup_arn)} characters is not under the table ARN"
    )
    assert details["BackupName"] == backup_name, f"create named it {details['BackupName']!r}"

    desc = _available(ddb, backup_arn, deadline)
    got = desc["BackupDetails"]
    assert (got["BackupArn"], got["BackupName"], got["BackupType"]) == (
        backup_arn, backup_name, "USER"
    ), f"backup details were name {got['BackupName']!r}, type {got['BackupType']!r}"
    src = desc["SourceTableDetails"]
    assert src["TableName"] == table, f"source table named {src['TableName']!r}"
    assert src["TableArn"] == table_arn, "source table ARN differs from the table's own ARN"
    assert src["TableId"] == source["TableId"], "source table id differs from DescribeTable's"
    assert src["KeySchema"] == key_schema, f"source key schema was {src['KeySchema']!r}"
    assert src["BillingMode"] == "PAY_PER_REQUEST", f"billing mode was {src['BillingMode']!r}"

    listed = [
        b for page in ddb.get_paginator("list_backups").paginate(TableName=table)
        for b in page["BackupSummaries"] if b["BackupArn"] == backup_arn
    ]
    assert [(b["BackupName"], b["TableName"]) for b in listed] == [(backup_name, table)], (
        f"ListBackups showed {[(b['BackupName'], b['TableName']) for b in listed]!r}"
    )

    ddb.delete_backup(BackupArn=backup_arn)
    got = _not_found(lambda: ddb.describe_backup(BackupArn=backup_arn))
    assert got == ("BackupNotFoundException", f"Backup not found: {backup_arn}"), (
        f"describing the deleted backup gave code {got[0]!r}, message of {len(got[1])} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
