"""ddb-ss-size-function-filters-on-string-length."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-size-function-filters-on-string-length"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email). The assertions
#: derive every expected set from these at run time, so a re-typed copy would silently weaken them.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """size(#n) filters on the name attribute's character length, not the attribute value itself.

    `> 10` selects the two longest names and `= 8` the one eight-character name among seed lengths
    8, 10, 10, 11, 13, so both a strict and an equality boundary are discriminating.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "size")
    for op, n in ((">", 10), ("=", 8)):
        items, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression=f"size(#n) {op} :l",
                                      ExpressionAttributeNames={"#n": "name"},
                                      ExpressionAttributeValues={":l": {"N": str(n)}})
        expected = sorted(r[0] for r in _ROWS if (len(r[5]) > n if op == ">" else len(r[5]) == n))
        assert expected, f"seed-derived expectation for size {op} {n} is empty"
        assert _ids(items) == expected, (
            f"size(name) {op} {n} returned {_ids(items)!r}, expected {expected!r}"
        )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh table under a minted name, seeded with ONE BatchWriteItem."""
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
    """The sorted id of every returned item."""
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
