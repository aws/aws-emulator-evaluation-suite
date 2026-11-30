"""batch-write-item-lowercase-return-item-collection-metrics-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-lowercase-return-item-collection-metrics-rejected"
GROUP = "batch"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _drop(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _puts(account, entries):
    return [{"PutRequest": {"Item": {
        "account": {"S": account}, "txn": {"S": txn}, "amount": {"N": amount},
    }}} for txn, amount in entries]


def _collection(ddb, table, account):
    items = ddb.query(
        TableName=table, ConsistentRead=True, KeyConditionExpression="account = :a",
        ExpressionAttributeValues={":a": {"S": account}},
    )["Items"]
    return [i["txn"]["S"] for i in items]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """ReturnItemCollectionMetrics is case-sensitive: 'size' refuses the BatchWriteItem and writes
    none of its items, while 'SIZE' writes them and reports their LSI item collection.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bwicm-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "account", "AttributeType": "S"},
            {"AttributeName": "txn", "AttributeType": "S"},
            {"AttributeName": "amount", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "account", "KeyType": "HASH"},
            {"AttributeName": "txn", "KeyType": "RANGE"},
        ],
        LocalSecondaryIndexes=[{
            "IndexName": "account-by-amount",
            "KeySchema": [
                {"AttributeName": "account", "KeyType": "HASH"},
                {"AttributeName": "amount", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    got = _refusal(lambda: ddb.batch_write_item(
        RequestItems={table: _puts("acct-refused", [("t-1", "5"), ("t-2", "9")])},
        ReturnItemCollectionMetrics="size",
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'size' at 'returnItemCollectionMetrics' failed to "
        "satisfy constraint: Member must satisfy enum value set: [SIZE, NONE]",
    ), f"ReturnItemCollectionMetrics='size' answered {got!r}"
    assert _collection(ddb, table, "acct-refused") == [], (
        f"the refused batch still wrote items: {_collection(ddb, table, 'acct-refused')!r}"
    )

    done = ddb.batch_write_item(
        RequestItems={table: _puts("acct-kept", [("t-1", "5"), ("t-2", "9")])},
        ReturnItemCollectionMetrics="SIZE",
    )
    assert done["UnprocessedItems"] == {}, f"the SIZE batch left {done['UnprocessedItems']!r}"
    metrics = done["ItemCollectionMetrics"]
    assert list(metrics) == [table], f"item collection metrics name tables {list(metrics)!r}"
    keys = [m["ItemCollectionKey"] for m in metrics[table]]
    assert keys and all(k == {"account": {"S": "acct-kept"}} for k in keys), (
        f"item collection keys were {keys!r}, expected only the written partition"
    )
    ranges = [m["SizeEstimateRangeGB"] for m in metrics[table]]
    assert all(len(r) == 2 and 0 <= r[0] <= r[1] for r in ranges), (
        f"SizeEstimateRangeGB values were {ranges!r}, expected [lower, upper] pairs"
    )
    assert _collection(ddb, table, "acct-kept") == ["t-1", "t-2"], (
        f"the SIZE batch's items read back as {_collection(ddb, table, 'acct-kept')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
