"""backup-outlives-its-deleted-table-and-restores-its-items-under-the-freed-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "backup-outlives-its-deleted-table-and-restores-its-items-under-the-freed-name"
GROUP = "backup-restore"
SERVICES = ["dynamodb"]

_RESTORE_WAIT_S = 1500.0
_LISTED_STATES = {"CREATING", "AVAILABLE"}
_ROWS = {
    "alpha": {"pk": {"S": "alpha"}, "qty": {"N": "3"}, "tags": {"SS": ["red", "blue"]}},
    "bravo": {"pk": {"S": "bravo"}, "qty": {"N": "-41.5"}, "blob": {"B": b"\x00\x01\x02"}},
    "charlie": {"pk": {"S": "charlie"}, "nested": {"M": {"depth": {"L": [{"BOOL": True}]}}}},
}


def _cap(ctx, want_s: float) -> float:
    """A poll deadline of ``want_s`` seconds, cut to what the runner has left less a margin."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 60.0))


def _until(read, done, cap_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + cap_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _canon(item: dict) -> dict:
    """``item`` with its set-typed values sorted, since DynamoDB keeps no order inside a set."""
    return {
        name: {kind: sorted(v) for kind, v in value.items()}
        if next(iter(value)) in ("SS", "NS", "BS") else value
        for name, value in item.items()
    }


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _status_or_none(ddb, name: str):
    try:
        return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` once it is no longer being created or restored, then wait until it is gone."""
    for attempt in range(10):
        status = _status_or_none(ddb, name)
        if status is None or status == "DELETING":
            break
        if status != "CREATING":
            try:
                ddb.delete_table(TableName=name)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ResourceInUseException":
                    raise
        time.sleep(min(30.0, 2.0 * 2**attempt))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_backup(ddb, arn: str) -> None:
    """Delete the backup; one still held by a restore answers BackupInUseException, so back off."""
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
        time.sleep(min(30.0, 2.0 * 2**attempt))


def _listed(ddb, table: str, arn: str):
    """The ListBackups summary for ``arn`` among the backups of ``table``, every page read."""
    found = None
    for page in ddb.get_paginator("list_backups").paginate(TableName=table):
        for summary in page.get("BackupSummaries", []):
            assert summary["BackupStatus"] in _LISTED_STATES, (
                f"ListBackups returned a backup in status {summary['BackupStatus']!r}, "
                f"outside {sorted(_LISTED_STATES)}"
            )
            if summary["BackupArn"] == arn:
                found = summary
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An on-demand backup outlives its source table: ListBackups still lists it by the table's
    name, and restoring it under the freed name brings back every item as written.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Restore.Tutorial.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ListBackups.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bkout-")
    backup_name = ctx.unique_name("sim2real-bkout-b-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    original = ddb.describe_table(TableName=table)["Table"]
    for row in _ROWS.values():
        ddb.put_item(TableName=table, Item=row)
    # A new table refuses CreateBackup until its continuous backups report ENABLED.
    _until(
        lambda: ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"][
            "ContinuousBackupsStatus"
        ],
        lambda s: s == "ENABLED",
        _cap(ctx, 300.0),
        "continuous backups ENABLED",
    )

    details = ddb.create_backup(TableName=table, BackupName=backup_name)["BackupDetails"]
    arn = details["BackupArn"]
    ctx.on_cleanup(lambda a=arn: _drop_backup(ddb, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/"
        rf"{re.escape(table)}/backup/[0-9]+-[0-9a-f]+",
        arn,
    ), f"CreateBackup returned a BackupArn of unexpected shape (length {len(arn)})"
    assert details["BackupStatus"] in _LISTED_STATES, (
        f"CreateBackup answered status {details['BackupStatus']!r}"
    )

    summary = _until(
        lambda: _listed(ddb, table, arn),
        lambda s: s is not None and s["BackupStatus"] == "AVAILABLE",
        _cap(ctx, 300.0),
        "the backup listed as AVAILABLE",
    )
    assert (summary["BackupName"], summary["TableName"], summary["BackupType"]) == (
        backup_name, table, "USER"
    ), f"ListBackups summarised the backup as {summary!r}"

    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    code, message = _refusal(lambda: ddb.describe_table(TableName=table))
    assert (code, message) == (
        "ResourceNotFoundException", f"Requested resource not found: Table: {table} not found"
    ), f"the deleted table was described as {(code, message)!r}"

    after = _until(
        lambda: _listed(ddb, table, arn),
        lambda s: s is not None,
        _cap(ctx, 120.0),
        "the backup still listed under the deleted table's name",
    )
    assert after["BackupStatus"] == "AVAILABLE", (
        f"the backup of the deleted table lists as {after['BackupStatus']!r}, expected AVAILABLE"
    )
    source = ddb.describe_backup(BackupArn=arn)["BackupDescription"]["SourceTableDetails"]
    assert (source["TableName"], source["TableId"]) == (table, original["TableId"]), (
        "DescribeBackup no longer names the deleted source table: "
        f"name {source['TableName']!r}, id matches {source['TableId'] == original['TableId']}"
    )

    restored = ddb.restore_table_from_backup(TargetTableName=table, BackupArn=arn)["TableDescription"]
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    assert restored["RestoreSummary"]["SourceBackupArn"] == arn, (
        "the restore names a different source backup"
    )

    live = _until(
        lambda: ddb.describe_table(TableName=table)["Table"],
        lambda t: t["TableStatus"] == "ACTIVE",
        _cap(ctx, _RESTORE_WAIT_S),
        "the restored table ACTIVE",
    )
    assert live["TableArn"] == original["TableArn"], "the restored table carries another ARN"
    assert live["TableId"] != original["TableId"], (
        "the restored table kept the deleted table's TableId; a restore creates a new table"
    )

    for key, row in _ROWS.items():
        got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
        assert got is not None and _canon(got) == _canon(row), (
            f"restored item {key!r} reads {got!r}, written as {row!r}"
        )
    keys = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        keys |= {item["pk"]["S"] for item in page["Items"]}
    assert keys == set(_ROWS), f"the restored table holds keys {sorted(keys)}, expected {sorted(_ROWS)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
