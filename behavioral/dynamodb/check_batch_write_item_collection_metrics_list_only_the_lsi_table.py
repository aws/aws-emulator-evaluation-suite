"""batch-write-item-collection-metrics-list-only-the-lsi-table."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-collection-metrics-list-only-the-lsi-table"
GROUP = "item-collections"
SERVICES = ["dynamodb"]


def _drop_table(ddb, name):
    """Delete one table and wait until DescribeTable no longer finds it."""

    def undo() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    return undo


def _collection_keys(metrics, table):
    """The partition key values named by the metrics entries for one table, sorted."""
    entries = metrics[table]
    keys = []
    for entry in entries:
        key = entry["ItemCollectionKey"]
        assert set(key) == {"owner"}, (
            f"an ItemCollectionKey names the partition key alone, got attributes {sorted(key)!r}"
        )
        low, high = entry["SizeEstimateRangeGB"]
        assert 0 <= low <= high, f"size estimate bounds must be ordered and non-negative: {[low, high]!r}"
        keys.append(key["owner"]["S"])
    return sorted(keys)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """BatchWriteItem with ReturnItemCollectionMetrics=SIZE lists only the table that has an LSI,
    with one partition-key-only entry per item collection written, and nothing for a plain table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/LSI.html
    """
    ddb = ctx.client("dynamodb")
    indexed = ctx.unique_name("sim2real-behav-icmlsi-")
    plain = ctx.unique_name("sim2real-behav-icmflat-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(
        TableName=indexed,
        KeySchema=[
            {"AttributeName": "owner", "KeyType": "HASH"},
            {"AttributeName": "entry", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "owner", "AttributeType": "S"},
            {"AttributeName": "entry", "AttributeType": "S"},
            {"AttributeName": "rank", "AttributeType": "N"},
        ],
        LocalSecondaryIndexes=[
            {
                "IndexName": "by-rank",
                "KeySchema": [
                    {"AttributeName": "owner", "KeyType": "HASH"},
                    {"AttributeName": "rank", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_drop_table(ddb, indexed))
    ddb.create_table(
        TableName=plain,
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_drop_table(ddb, plain))
    for name in (indexed, plain):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def put(owner, entry, rank):
        item = {"owner": {"S": owner}, "entry": {"S": entry}, "rank": {"N": str(rank)}}
        return {"PutRequest": {"Item": item}}

    first = ddb.batch_write_item(
        RequestItems={
            indexed: [put("ada", "e1", 7), put("ada", "e2", 3), put("bo", "e1", 5)],
            plain: [{"PutRequest": {"Item": {"owner": {"S": "ada"}, "note": {"S": "flat"}}}}],
        },
        ReturnItemCollectionMetrics="SIZE",
    )
    assert not first.get("UnprocessedItems"), f"a four-item batch left work unprocessed: {first['UnprocessedItems']!r}"
    metrics = first["ItemCollectionMetrics"]
    assert set(metrics) == {indexed}, (
        f"only the table with an LSI is listed; got {len(metrics)} table entries, "
        f"indexed listed={indexed in metrics!r}, plain listed={plain in metrics!r}"
    )
    keys = _collection_keys(metrics, indexed)
    assert keys == ["ada", "bo"], (
        f"one entry per item collection written, however many puts it took; got collection keys {keys!r}"
    )

    ranked = ddb.query(
        TableName=indexed,
        IndexName="by-rank",
        KeyConditionExpression="#o = :o",
        ExpressionAttributeNames={"#o": "owner"},
        ExpressionAttributeValues={":o": {"S": "ada"}},
        ConsistentRead=True,
    )["Items"]
    order = [(i["entry"]["S"], i["rank"]["N"]) for i in ranked]
    assert order == [("e2", "3"), ("e1", "7")], f"the LSI holds both ada items in rank order, got {order!r}"
    flat = ddb.get_item(TableName=plain, Key={"owner": {"S": "ada"}}, ConsistentRead=True).get("Item")
    assert flat == {"owner": {"S": "ada"}, "note": {"S": "flat"}}, f"the plain table holds its put, got {flat!r}"

    second = ddb.batch_write_item(
        RequestItems={
            indexed: [{"DeleteRequest": {"Key": {"owner": {"S": "bo"}, "entry": {"S": "e1"}}}}],
            plain: [{"PutRequest": {"Item": {"owner": {"S": "cy"}}}}],
        },
        ReturnItemCollectionMetrics="SIZE",
    )
    assert not second.get("UnprocessedItems"), f"a two-item batch left work unprocessed: {second['UnprocessedItems']!r}"
    keys = _collection_keys(second["ItemCollectionMetrics"], indexed)
    assert keys == ["bo"], f"a delete on the LSI table reports its collection, got {keys!r}"
    gone = ddb.get_item(TableName=indexed, Key={"owner": {"S": "bo"}, "entry": {"S": "e1"}}, ConsistentRead=True)
    assert "Item" not in gone, f"the deleted item is still readable: {gone.get('Item')!r}"

    third = ddb.batch_write_item(
        RequestItems={plain: [{"PutRequest": {"Item": {"owner": {"S": "dee"}}}}]},
        ReturnItemCollectionMetrics="SIZE",
    )
    assert not third.get("ItemCollectionMetrics"), (
        f"a batch touching only a table without an LSI reports no collections, got {third['ItemCollectionMetrics']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
