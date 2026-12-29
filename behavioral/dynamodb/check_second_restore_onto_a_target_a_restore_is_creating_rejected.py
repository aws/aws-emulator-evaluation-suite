"""second-restore-onto-a-target-a-restore-is-creating-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-restore-onto-a-target-a-restore-is-creating-rejected"
GROUP = "backup-restore"
SERVICES = ["dynamodb"]

_RESTORE_WAIT_S = 1500.0
_SEEDED = [
    {"pk": {"S": "order-1"}, "total": {"N": "12"}},
    {"pk": {"S": "order-2"}, "total": {"N": "7"}, "note": {"S": "gift"}},
]


def _deadline_s(ctx, want_s: float) -> float:
    """``want_s``, or less when the runner has less time left (keeping a margin for teardown)."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 60.0))


def _wait_for(read, ok, limit_s: float, label: str):
    """Poll ``read`` every 2 s until ``ok`` holds; raise with the last value on timeout."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last saw {seen!r}")
        time.sleep(2.0)


def _code_and_message(call) -> tuple[str, str]:
    """The error ``call`` raises as (code, message); an accepted call raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _table_status(ddb, name: str):
    try:
        return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_table(ddb, name: str) -> None:
    """Delete the table once its create or restore has finished, then wait for it to vanish."""
    for attempt in range(10):
        status = _table_status(ddb, name)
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


def _remove_backup(ddb, arn: str) -> None:
    """Delete the backup, backing off while a restore still uses it (BackupInUseException)."""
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A RestoreTableFromBackup onto a target another restore is still creating is refused
    TableInUseException naming that backup, later TableAlreadyExistsException; the first completes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_RestoreTableFromBackup.html
    """
    ddb = ctx.client("dynamodb")
    source = ctx.unique_name("sim2real-rstdup-src-")
    target = ctx.unique_name("sim2real-rstdup-dst-")

    ddb.create_table(
        TableName=source,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=source: _remove_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=source, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    for row in _SEEDED:
        ddb.put_item(TableName=source, Item=row)
    # A new table refuses CreateBackup until its continuous backups report ENABLED.
    _wait_for(
        lambda: ddb.describe_continuous_backups(TableName=source)["ContinuousBackupsDescription"][
            "ContinuousBackupsStatus"
        ],
        lambda s: s == "ENABLED",
        _deadline_s(ctx, 300.0),
        "continuous backups ENABLED",
    )

    arn = ddb.create_backup(TableName=source, BackupName=ctx.unique_name("sim2real-rstdup-b-"))[
        "BackupDetails"
    ]["BackupArn"]
    ctx.on_cleanup(lambda a=arn: _remove_backup(ddb, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/"
        rf"{re.escape(source)}/backup/[0-9]+-[0-9a-f]+",
        arn,
    ), f"CreateBackup returned a BackupArn of unexpected shape (length {len(arn)})"
    _wait_for(
        lambda: ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]["BackupStatus"],
        lambda s: s == "AVAILABLE",
        _deadline_s(ctx, 300.0),
        "backup AVAILABLE",
    )

    first = ddb.restore_table_from_backup(TargetTableName=target, BackupArn=arn)["TableDescription"]
    ctx.on_cleanup(lambda n=target: _remove_table(ddb, n))
    assert first["TableName"] == target, f"the first restore created {first['TableName']!r}"
    assert first["RestoreSummary"]["SourceBackupArn"] == arn, (
        "the first restore names a different source backup"
    )
    first_id = first["TableId"]

    # Sent at once, while the first restore is still creating the target: refused as in use.
    code, message = _code_and_message(
        lambda: ddb.restore_table_from_backup(TargetTableName=target, BackupArn=arn)
    )
    assert (code, message) == (
        "TableInUseException",
        f"Table: {target} is already being restored from backup: {arn}",
    ), f"the second restore onto the still-restoring target was answered {(code, message)!r}"

    live = _wait_for(
        lambda: ddb.describe_table(TableName=target)["Table"],
        lambda t: t["TableStatus"] == "ACTIVE",
        _deadline_s(ctx, _RESTORE_WAIT_S),
        "restored table ACTIVE",
    )
    assert live["TableId"] == first_id, (
        "the table at the target name is not the one the first restore created"
    )
    rows = []
    for page in ddb.get_paginator("scan").paginate(TableName=target, ConsistentRead=True):
        rows.extend(page["Items"])
    by_key = {r["pk"]["S"]: r for r in rows}
    assert len(rows) == len(_SEEDED) and by_key == {r["pk"]["S"]: r for r in _SEEDED}, (
        f"the restored table holds {rows!r}, expected exactly the seeded items"
    )

    code, message = _code_and_message(
        lambda: ddb.restore_table_from_backup(TargetTableName=target, BackupArn=arn)
    )
    assert (code, message) == ("TableAlreadyExistsException", f"Table already exists: {target}"), (
        f"a restore onto the now ACTIVE restored table was answered {(code, message)!r}"
    )
    again = ddb.describe_table(TableName=target)["Table"]
    assert (again["TableStatus"], again["TableId"]) == ("ACTIVE", first_id), (
        f"the refused restore disturbed the restored table: status {again['TableStatus']!r}, "
        f"same id {again['TableId'] == first_id}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
