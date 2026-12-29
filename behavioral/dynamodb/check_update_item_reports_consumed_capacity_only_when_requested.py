"""update-item-reports-consumed-capacity-only-when-requested."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-reports-consumed-capacity-only-when-requested"
GROUP = "capacity"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bump(ddb, table: str, **extra) -> dict:
    """Add one to the counter item's tally and return the whole UpdateItem response."""
    return ddb.update_item(
        TableName=table,
        Key={"id": {"S": "tally"}},
        UpdateExpression="ADD hits :one",
        ExpressionAttributeValues={":one": {"N": "1"}},
        ReturnValues="UPDATED_NEW",
        **extra,
    )


def _hits(resp: dict) -> str:
    return resp["Attributes"]["hits"]["N"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem leaves ConsumedCapacity out unless ReturnConsumedCapacity asks for it: omitted
    when absent or NONE, the 1.0 aggregate for TOTAL, and the Table breakdown for INDEXES.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-uicc-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    assert created["TableDescription"]["TableName"] == table, (
        f"CreateTable described {created['TableDescription']['TableName']!r}, not {table!r}"
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    unasked = _bump(ddb, table)
    assert "ConsumedCapacity" not in unasked, (
        f"UpdateItem without ReturnConsumedCapacity returned {unasked.get('ConsumedCapacity')!r}"
    )
    assert _hits(unasked) == "1", f"first update left hits at {_hits(unasked)!r}, expected '1'"

    declined = _bump(ddb, table, ReturnConsumedCapacity="NONE")
    assert "ConsumedCapacity" not in declined, (
        f"UpdateItem with ReturnConsumedCapacity=NONE returned {declined.get('ConsumedCapacity')!r}"
    )
    assert _hits(declined) == "2", f"second update left hits at {_hits(declined)!r}, expected '2'"

    total = _bump(ddb, table, ReturnConsumedCapacity="TOTAL")
    assert _hits(total) == "3", f"third update left hits at {_hits(total)!r}, expected '3'"
    total_cc = total.get("ConsumedCapacity")
    assert total_cc is not None, f"ReturnConsumedCapacity=TOTAL returned no ConsumedCapacity: {total!r}"
    assert total_cc.get("TableName") == table, (
        f"TOTAL ConsumedCapacity names table {total_cc.get('TableName')!r}, expected {table!r}"
    )
    assert total_cc.get("CapacityUnits") == 1.0, (
        f"a small-item update must cost 1.0 write unit, TOTAL reported {total_cc.get('CapacityUnits')!r}"
    )
    assert "Table" not in total_cc, f"TOTAL must carry no per-table breakdown, got {total_cc!r}"

    itemized = _bump(ddb, table, ReturnConsumedCapacity="INDEXES")
    assert _hits(itemized) == "4", f"fourth update left hits at {_hits(itemized)!r}, expected '4'"
    indexed_cc = itemized.get("ConsumedCapacity")
    assert indexed_cc is not None, f"ReturnConsumedCapacity=INDEXES returned no ConsumedCapacity: {itemized!r}"
    assert indexed_cc.get("TableName") == table and indexed_cc.get("CapacityUnits") == 1.0, (
        f"INDEXES aggregate was {indexed_cc!r}, expected table {table!r} at 1.0 units"
    )
    assert indexed_cc.get("Table", {}).get("CapacityUnits") == 1.0, (
        f"INDEXES must charge the base table 1.0 units, breakdown was {indexed_cc.get('Table')!r}"
    )
    stray = sorted(k for k in ("GlobalSecondaryIndexes", "LocalSecondaryIndexes") if k in indexed_cc)
    assert stray == [], f"a table with no indexes reported index entries {stray!r}: {indexed_cc!r}"

    stored = ddb.get_item(TableName=table, Key={"id": {"S": "tally"}}, ConsistentRead=True).get("Item")
    assert stored == {"id": {"S": "tally"}, "hits": {"N": "4"}}, (
        f"every update must apply whether or not capacity was reported; the item reads {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
