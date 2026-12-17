"""transact-write-items-collection-metrics-name-each-written-lsi-collection."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-collection-metrics-name-each-written-lsi-collection"
GROUP = "item-collections"
SERVICES = ["dynamodb"]


def _remove_table(ddb, name):
    """Delete the table, tolerating only its absence, and wait until it is gone."""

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


def _keys_reported(metrics, table):
    """Sorted partition key values of one table's metrics entries, each with ordered bounds."""
    found = []
    for entry in metrics[table]:
        key = entry["ItemCollectionKey"]
        assert list(key) == ["acct"], f"ItemCollectionKey holds only the partition key, got {sorted(key)!r}"
        bounds = entry["SizeEstimateRangeGB"]
        assert len(bounds) == 2 and 0 <= bounds[0] <= bounds[1], f"size estimate is not two ordered bounds: {bounds!r}"
        found.append(key["acct"]["S"])
    return sorted(found)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """TransactWriteItems with ReturnItemCollectionMetrics=SIZE reports, for the LSI table only, the
    collections its Puts, Updates and Deletes wrote, each once; a ConditionCheck and a plain table add none.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    ledger = ctx.unique_name("sim2real-behav-txicl-")
    side = ctx.unique_name("sim2real-behav-txicp-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(
        TableName=ledger,
        KeySchema=[
            {"AttributeName": "acct", "KeyType": "HASH"},
            {"AttributeName": "txn", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "acct", "AttributeType": "S"},
            {"AttributeName": "txn", "AttributeType": "S"},
            {"AttributeName": "posted", "AttributeType": "S"},
        ],
        LocalSecondaryIndexes=[
            {
                "IndexName": "by-posted",
                "KeySchema": [
                    {"AttributeName": "acct", "KeyType": "HASH"},
                    {"AttributeName": "posted", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_remove_table(ddb, ledger))
    ddb.create_table(
        TableName=side,
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_remove_table(ddb, side))
    for name in (ledger, side):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def key(acct, txn):
        return {"acct": {"S": acct}, "txn": {"S": txn}}

    for acct in ("north", "south", "west"):
        ddb.put_item(TableName=ledger, Item={**key(acct, "t0"), "posted": {"S": "2020-01-01"}})

    out = ddb.transact_write_items(
        TransactItems=[
            {"Put": {"TableName": ledger, "Item": {**key("east", "t1"), "posted": {"S": "2021-03-04"}}}},
            {"Put": {"TableName": ledger, "Item": {**key("east", "t2"), "posted": {"S": "2021-03-05"}}}},
            {
                "Update": {
                    "TableName": ledger,
                    "Key": key("north", "t0"),
                    "UpdateExpression": "SET posted = :p",
                    "ExpressionAttributeValues": {":p": {"S": "2022-05-06"}},
                }
            },
            {"Delete": {"TableName": ledger, "Key": key("south", "t0")}},
            {
                "ConditionCheck": {
                    "TableName": ledger,
                    "Key": key("west", "t0"),
                    "ConditionExpression": "attribute_exists(posted)",
                }
            },
            {"Put": {"TableName": side, "Item": {"acct": {"S": "east"}}}},
        ],
        ReturnItemCollectionMetrics="SIZE",
    )
    metrics = out["ItemCollectionMetrics"]
    assert set(metrics) == {ledger}, (
        f"only the LSI table is listed; {len(metrics)} table entries, ledger listed={ledger in metrics!r}, "
        f"plain listed={side in metrics!r}"
    )
    reported = _keys_reported(metrics, ledger)
    assert reported == ["east", "north", "south"], (
        f"each collection a Put, Update or Delete wrote is reported once and the ConditionCheck's is not; "
        f"got {reported!r}"
    )

    north = ddb.query(
        TableName=ledger,
        IndexName="by-posted",
        KeyConditionExpression="acct = :a AND posted > :d",
        ExpressionAttributeValues={":a": {"S": "north"}, ":d": {"S": "2022-01-01"}},
        ConsistentRead=True,
    )["Items"]
    assert [i["txn"]["S"] for i in north] == ["t0"], f"the update moved north into the LSI range, got {north!r}"
    south = ddb.get_item(TableName=ledger, Key=key("south", "t0"), ConsistentRead=True)
    assert "Item" not in south, f"the transactional delete left the item behind: {south.get('Item')!r}"
    east = ddb.get_item(TableName=ledger, Key=key("east", "t1"), ConsistentRead=True).get("Item")
    assert east == {**key("east", "t1"), "posted": {"S": "2021-03-04"}}, f"the transactional put reads back as {east!r}"

    quiet = ddb.transact_write_items(
        TransactItems=[{"Put": {"TableName": side, "Item": {"acct": {"S": "solo"}}}}],
        ReturnItemCollectionMetrics="SIZE",
    )
    assert not quiet.get("ItemCollectionMetrics"), (
        f"a transaction on a table without an LSI reports no collections, got {quiet['ItemCollectionMetrics']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
