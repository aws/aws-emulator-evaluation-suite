"""restored-backup-secondary-indexes-serve-the-backed-up-items."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'restored-backup-secondary-indexes-serve-the-backed-up-items'
GROUP = 'backup-restore'
SERVICES = ['dynamodb']

_RESTORE_BUDGET_S = 1500

_ITEMS = [
    ("acct-1", "2024-01", "red", "07"),
    ("acct-1", "2024-02", "blue", "03"),
    ("acct-1", "2024-03", "red", "11"),
    ("acct-2", "2024-01", "green", "05"),
    ("acct-2", "2024-04", "red", "01"),
]


def _drop(ddb, name: str) -> None:
    """Delete the table once it can be deleted; an absent table is already gone."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status in ("CREATING", "UPDATING"):
            ddb.get_waiter("table_exists").wait(
                TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
            )
        if status != "DELETING":
            ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_backup(ddb, arn: str) -> None:
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _poll(read, done, ctx, what: str):
    """Read until ``done`` holds, bounded by the declared budget and what the check has left."""
    left = ctx.time_left()
    budget = min(_RESTORE_BUDGET_S, left - 90) if left else _RESTORE_BUDGET_S
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last read {str(value)[:300]!r}")
        time.sleep(2)


def _query_keys(ddb, table: str, index: str, cond: str, values: dict, consistent: bool) -> list:
    pages = ddb.get_paginator("query").paginate(
        TableName=table, IndexName=index, KeyConditionExpression=cond,
        ExpressionAttributeValues=values, ConsistentRead=consistent,
    )
    return [(i["acct"]["S"], i["month"]["S"]) for page in pages for i in page["Items"]]


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateBackup.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A table restored from an on-demand backup carries its local and global secondary indexes
    with their entries: querying each index on the restored table returns the backed-up items
    in the index's own sort order."""
    ddb = ctx.client("dynamodb")
    source = ctx.unique_name("sim2real-ddbrsi-src-")
    target = ctx.unique_name("sim2real-ddbrsi-dst-")
    attrs = [("acct", "S"), ("month", "S"), ("colour", "S"), ("rank", "S")]
    ddb.create_table(
        TableName=source,
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": t} for n, t in attrs],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"},
                   {"AttributeName": "month", "KeyType": "RANGE"}],
        LocalSecondaryIndexes=[{
            "IndexName": "by-rank",
            "KeySchema": [{"AttributeName": "acct", "KeyType": "HASH"},
                          {"AttributeName": "rank", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        GlobalSecondaryIndexes=[{
            "IndexName": "by-colour",
            "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"},
                          {"AttributeName": "month", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ddb, source))
    ddb.get_waiter("table_exists").wait(
        TableName=source, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    for acct, month, colour, rank in _ITEMS:
        ddb.put_item(TableName=source, Item={
            "acct": {"S": acct}, "month": {"S": month},
            "colour": {"S": colour}, "rank": {"S": rank},
        })

    # fixed-wait: an on-demand backup is guaranteed to hold only what was committed at least
    # one minute before its request, so the request waits that minute out.
    time.sleep(65)
    backup = ddb.create_backup(TableName=source, BackupName=ctx.unique_name("sim2real-ddbrsi-"))
    arn = backup["BackupDetails"]["BackupArn"]
    ctx.on_cleanup(lambda a=arn: _drop_backup(ddb, a))
    arn_shape = rf"arn:aws[a-z-]*:dynamodb:[a-z0-9-]+:\d{{12}}:table/{re.escape(source)}/backup/.+"
    assert re.fullmatch(arn_shape, arn), (
        f"CreateBackup answered a {len(arn)}-character ARN not shaped as a backup of the source"
    )
    _poll(lambda: ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"],
          lambda d: d["BackupStatus"] == "AVAILABLE", ctx, "the backup")

    ddb.restore_table_from_backup(TargetTableName=target, BackupArn=arn)
    ctx.on_cleanup(lambda: _drop(ddb, target))
    restored = _poll(
        lambda: ddb.describe_table(TableName=target)["Table"],
        lambda t: t["TableStatus"] == "ACTIVE" and all(
            g["IndexStatus"] == "ACTIVE" for g in t.get("GlobalSecondaryIndexes", [])),
        ctx, "the restored table",
    )
    lsis = [i["IndexName"] for i in restored.get("LocalSecondaryIndexes", [])]
    gsis = [i["IndexName"] for i in restored.get("GlobalSecondaryIndexes", [])]
    assert (lsis, gsis) == (["by-rank"], ["by-colour"]), (
        f"the restored table has LSIs {lsis!r} and GSIs {gsis!r}"
    )

    # The local index orders acct-1 by rank ("03" < "07" < "11"), not by month.
    by_rank = _query_keys(ddb, target, "by-rank", "acct = :a", {":a": {"S": "acct-1"}}, True)
    assert by_rank == [("acct-1", "2024-02"), ("acct-1", "2024-01"), ("acct-1", "2024-03")], (
        f"the restored local index answered {by_rank!r}"
    )
    # Global index reads are eventually consistent, so they are polled until they converge.
    want_red = [("acct-1", "2024-01"), ("acct-1", "2024-03"), ("acct-2", "2024-04")]
    red = _poll(
        lambda: _query_keys(ddb, target, "by-colour", "colour = :c", {":c": {"S": "red"}}, False),
        lambda keys: keys == want_red, ctx, "the restored global index",
    )
    assert red == want_red, f"the restored global index answered {red!r}"
    green = _query_keys(ddb, target, "by-colour", "colour = :c", {":c": {"S": "green"}}, False)
    assert green == [("acct-2", "2024-01")], f"the restored global index answered green {green!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
