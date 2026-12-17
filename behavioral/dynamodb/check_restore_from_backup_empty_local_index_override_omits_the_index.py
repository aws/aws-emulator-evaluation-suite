"""restore-from-backup-empty-local-index-override-omits-the-index."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-backup-empty-local-index-override-omits-the-index"
GROUP = "backup-restore"
SERVICES = ["dynamodb"]

_BUDGET_S = 1500
_INDEX = "by-rank"
_ROWS = [("lane", "a", "30"), ("lane", "b", "10"), ("lane", "c", "20")]


def _seconds_left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 30.0))


def _wait(ctx, read, done, what: str, cap: float):
    """Poll ``read()`` until ``done(value)``, within the check's remaining time."""
    deadline = time.monotonic() + _seconds_left(ctx, cap)
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _status(ddb, name: str):
    try:
        return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_table(ctx, ddb, name: str) -> None:
    """Delete once the table is out of CREATING, then wait until DescribeTable finds nothing."""
    _wait(ctx, lambda: _status(ddb, name), lambda s: s != "CREATING", f"{name} settled", 900)
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(ctx, lambda: _status(ddb, name), lambda s: s is None, f"{name} deleted", 300)


def _drop_backup(ddb, arn: str) -> None:
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call()`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _backup(ctx, ddb, table: str) -> str:
    """CreateBackup, retried while the new table's continuous backups are still enabling."""
    for attempt in range(8):
        try:
            arn = ddb.create_backup(
                TableName=table, BackupName=ctx.unique_name("sim2real-lsio-bk-")
            )["BackupDetails"]["BackupArn"]
            ctx.on_cleanup(lambda a=arn: _drop_backup(ddb, a))
            return arn
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("CreateBackup was never accepted")


def _ranked(ddb, table: str) -> list[str]:
    pages = ddb.get_paginator("query").paginate(
        TableName=table, IndexName=_INDEX, ConsistentRead=True,
        KeyConditionExpression="pk = :p", ExpressionAttributeValues={":p": {"S": "lane"}},
    )
    return [i["sk"]["S"] for page in pages for i in page["Items"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A backup restored with an empty LocalSecondaryIndexOverride yields a table with no local
    index: the backed-up items are all served by the base table, and a Query on the omitted
    index is refused while the source table still serves it in rank order.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Restore.Tutorial.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_RestoreTableFromBackup.html
    """
    ddb = ctx.client("dynamodb")
    source = ctx.unique_name("sim2real-lsio-src-")
    target = ctx.unique_name("sim2real-lsio-dst-")

    ddb.create_table(
        TableName=source,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
            {"AttributeName": "rank", "AttributeType": "N"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        LocalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "rank", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ctx, ddb, source))
    _wait(ctx, lambda: _status(ddb, source), lambda s: s == "ACTIVE", "source ACTIVE", 300)

    for pk, sk, rank in _ROWS:
        ddb.put_item(TableName=source, Item={"pk": {"S": pk}, "sk": {"S": sk}, "rank": {"N": rank}})
    order = _ranked(ddb, source)
    assert order == ["b", "c", "a"], f"the source's local index served sort keys {order!r}, expected rank order"

    arn = _backup(ctx, ddb, source)
    _wait(
        ctx,
        lambda: ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]["BackupStatus"],
        lambda s: s == "AVAILABLE", "backup AVAILABLE", 600,
    )

    ddb.restore_table_from_backup(TargetTableName=target, BackupArn=arn, LocalSecondaryIndexOverride=[])
    ctx.on_cleanup(lambda: _drop_table(ctx, ddb, target))
    _wait(ctx, lambda: _status(ddb, target), lambda s: s == "ACTIVE", "restored table ACTIVE", _BUDGET_S)

    table = ddb.describe_table(TableName=target)["Table"]
    assert "LocalSecondaryIndexes" not in table, (
        f"the restored table still lists local indexes {table.get('LocalSecondaryIndexes')!r}"
    )
    keys = [(k["AttributeName"], k["KeyType"]) for k in table["KeySchema"]]
    assert keys == [("pk", "HASH"), ("sk", "RANGE")], f"the restored key schema is {keys!r}"

    pages = ddb.get_paginator("query").paginate(
        TableName=target, ConsistentRead=True,
        KeyConditionExpression="pk = :p", ExpressionAttributeValues={":p": {"S": "lane"}},
    )
    served = [(i["sk"]["S"], i["rank"]["N"]) for page in pages for i in page["Items"]]
    assert served == [("a", "30"), ("b", "10"), ("c", "20")], (
        f"the restored base table served {served!r}, expected every backed-up item in sort-key order"
    )

    got = _refusal(lambda: ddb.query(
        TableName=target, IndexName=_INDEX,
        KeyConditionExpression="pk = :p", ExpressionAttributeValues={":p": {"S": "lane"}},
    ))
    assert got == ("ValidationException", f"The table does not have the specified index: {_INDEX}"), (
        f"a Query on the omitted index answered {got!r}"
    )

    again = _ranked(ddb, source)
    assert again == ["b", "c", "a"], f"after the restore the source's local index served {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
