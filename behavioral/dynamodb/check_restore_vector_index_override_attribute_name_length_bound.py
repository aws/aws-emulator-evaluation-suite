"""restore-vector-index-override-attribute-name-length-bound."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'restore-vector-index-override-attribute-name-length-bound'
GROUP = 'backup-restore'
SERVICES = ['dynamodb']

# A restore of a small table, then the backfill of its vector index, both run for minutes.
_RESTORE_BUDGET_S = 1500
_INDEX = "nearby"
_QUERY = [{"N": "0.5"}, {"N": "-0.25"}, {"N": "1"}]


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(ctx, read, what: str):
    """Re-read until ``read()`` is truthy, backing off from 2 s, inside the declared budget."""
    deadline = time.monotonic() + min(_RESTORE_BUDGET_S, ctx.time_left() - 120)
    pause = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within the budget")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _index_active(ddb, table: str):
    t = ddb.describe_table(TableName=table)["Table"]
    idx = t.get("VectorIndexes") or []
    if t["TableStatus"] == "ACTIVE" and idx and all(i.get("IndexStatus") == "ACTIVE" for i in idx):
        return t
    return None


def _drop_table(ddb, table: str) -> None:
    """Delete ``table`` once it accepts a delete, and wait until it is gone."""
    try:
        ddb.get_waiter("table_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 125}
        )
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_backup(ddb, arn: str) -> None:
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _vector_index(attr: str) -> dict:
    return {
        "IndexName": _INDEX,
        "VectorAttribute": {"AttributeName": attr},
        "Dimensions": 3,
        "DistanceFunction": "EUCLIDEAN",
        "Projection": {"ProjectionType": "KEYS_ONLY"},
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A restore's vector index override takes a vector attribute name of up to 255 characters:
    one of 256 is refused and creates no table, while 255 restores a table whose index finds
    the backed-up item.
    """
    ddb = ctx.client("dynamodb")
    source = ctx.unique_name("sim2real-behav-ddbvo-src-")
    target = ctx.unique_name("sim2real-behav-ddbvo-dst-")
    attr = "v" * 255

    ddb.create_table(
        TableName=source,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[_vector_index(attr)],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, source))
    _until(ctx, lambda: _index_active(ddb, source), "the source table's vector index going ACTIVE")
    ddb.put_item(TableName=source, Item={"id": {"S": "doc-1"}, attr: {"L": _QUERY}})
    # A new table refuses CreateBackup until its backup capability reports ENABLED.
    _until(
        ctx,
        lambda: ddb.describe_continuous_backups(TableName=source)["ContinuousBackupsDescription"][
            "ContinuousBackupsStatus"
        ] == "ENABLED",
        "backups becoming available on the source table",
    )

    backup = ddb.create_backup(TableName=source, BackupName=ctx.unique_name("sim2real-behav-ddbvo-"))
    backup_arn = backup["BackupDetails"]["BackupArn"]
    ctx.on_cleanup(lambda: _drop_backup(ddb, backup_arn))
    _until(
        ctx,
        lambda: ddb.describe_backup(BackupArn=backup_arn)["BackupDescription"]["BackupDetails"][
            "BackupStatus"
        ] == "AVAILABLE",
        "the backup becoming AVAILABLE",
    )

    too_long = "v" * 256
    got = _error(
        lambda: ddb.restore_table_from_backup(
            TargetTableName=target, BackupArn=backup_arn,
            VectorIndexOverride=[_vector_index(too_long)],
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at "
        "'vectorIndexOverride.1.member.vectorAttribute.attributeName' failed to satisfy "
        "constraint: Member must have length less than or equal to 255",
    ), f"a 256-character override gave {got!r}"
    code, message = _error(lambda: ddb.describe_table(TableName=target))
    assert code == "ResourceNotFoundException" and target in message, (
        f"the refused restore left the target table readable: {code!r}, {message!r}"
    )

    restored = ddb.restore_table_from_backup(
        TargetTableName=target, BackupArn=backup_arn, VectorIndexOverride=[_vector_index(attr)]
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, target))
    assert restored["TableDescription"]["TableName"] == target, (
        f"the restore answered for {restored['TableDescription'].get('TableName')!r}"
    )

    table = _until(ctx, lambda: _index_active(ddb, target), "the restored vector index going ACTIVE")
    names = [i["VectorAttribute"]["AttributeName"] for i in table["VectorIndexes"]]
    assert names == [attr], f"restored vector attributes have lengths {[len(n) for n in names]!r}"

    item = ddb.get_item(TableName=target, Key={"id": {"S": "doc-1"}}, ConsistentRead=True)
    assert item.get("Item", {}).get(attr) == {"L": _QUERY}, (
        f"the restored item holds {sorted(len(k) for k in item.get('Item', {}))!r}-length names"
    )

    def _found():
        hits = ddb.search_vectors(
            TableName=target, IndexName=_INDEX, SearchVector=_QUERY, TopK=1
        )["SearchResults"]
        return hits or None

    hits = _until(ctx, _found, "the restored index returning the backed-up item")
    assert [h["Item"] for h in hits] == [{"id": {"S": "doc-1"}}], (
        f"the restored index returned {hits!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
