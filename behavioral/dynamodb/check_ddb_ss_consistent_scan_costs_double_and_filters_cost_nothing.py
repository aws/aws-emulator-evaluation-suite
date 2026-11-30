"""ddb-ss-consistent-scan-costs-double-and-filters-cost-nothing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-consistent-scan-costs-double-and-filters-cost-nothing"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email). Every expected set
#: is derived from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A strongly consistent scan consumes exactly twice the eventually consistent one, and
    Select=COUNT, a FilterExpression or a projection (applied after the read) reduce nothing.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "rcu")

    def units(**kw):
        resp = ddb.scan(TableName=name, ReturnConsumedCapacity="TOTAL", **kw)
        cap = resp.get("ConsumedCapacity") or {}
        assert cap.get("TableName") == name, f"ConsumedCapacity is {cap!r}, expected one for {name!r}"
        return cap["CapacityUnits"]

    # Ratios only: absolute units depend on the table's partition count.
    eventual = units()
    strong = units(ConsistentRead=True)
    assert eventual > 0, f"an eventually consistent scan of five items consumed {eventual!r} units"
    assert strong == 2 * eventual, (
        f"a strongly consistent scan consumed {strong!r} units, expected exactly twice the "
        f"eventual {eventual!r}"
    )
    variants = {
        "Select=COUNT": units(ConsistentRead=True, Select="COUNT"),
        "filter matching nothing": units(ConsistentRead=True, FilterExpression="#s = :z",
                                         ExpressionAttributeNames={"#s": "status"},
                                         ExpressionAttributeValues={":z": {"S": "zzz"}}),
    }
    assert variants == {k: strong for k in variants}, (
        f"post-read reductions changed the cost: {variants!r}, expected {strong!r} for each"
    )
    projected = units(ProjectionExpression="id")
    assert projected == eventual, (
        f"a projected eventual scan consumed {projected!r}, the unprojected one {eventual!r}"
    )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """Create an id/timestamp-keyed table and seed _ROWS with one BatchWriteItem."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbss-{short}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": _item(r)}} for r in _ROWS]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


def _ids(items) -> list:
    return sorted(i["id"]["S"] for i in items)


def _scan_all(ddb, **kw) -> tuple:
    """Every page of a strongly consistent scan: (items, Count sum, ScannedCount sum, pages)."""
    items, count, scanned, pages, start = [], 0, 0, 0, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(ConsistentRead=True, **kw, **extra)
        items.extend(page.get("Items", []))
        count += page["Count"]
        scanned += page["ScannedCount"]
        pages += 1
        start = page.get("LastEvaluatedKey")
        if not start:
            return items, count, scanned, pages


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
