"""ddb-ss-score-equality-filter-matches-every-spelling-of-the-number."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-score-equality-filter-matches-every-spelling-of-the-number"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five records as (id, timestamp, status, category, score, name, email). Every expected set is
#: derived from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`score = :v` and `score IN (...)` match a stored N score however the operand spells it (95.0, 095, 9.5E1).

    N is a decimal, not a string, and a score written as 78.000 reads back as 78.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "spl")
    top = sorted(r[0] for r in _ROWS if r[4] == "95")
    for spelling in ("95", "95.0", "095", "9.5E1", "95.000"):
        items, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression="score = :v",
                                      ExpressionAttributeValues={":v": {"N": spelling}})
        assert _ids(items) == top, (
            f"`score = {spelling}` returned {_ids(items)!r}, expected {top!r}: every spelling of 95 "
            f"is the same number"
        )
    pair = sorted(r[0] for r in _ROWS if r[4] in ("92", "45"))
    items, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression="score IN (:x, :y)",
                                  ExpressionAttributeValues={":x": {"N": "92.00"}, ":y": {"N": "4.5e1"}})
    assert _ids(items) == pair, (
        f"`score IN (92.00, 4.5e1)` returned {_ids(items)!r}, expected {pair!r}"
    )
    items, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression="score = :v",
                                  ExpressionAttributeValues={":v": {"N": "9.5"}})
    assert _ids(items) == [], f"`score = 9.5` returned {_ids(items)!r}, expected no record"

    row = next(r for r in _ROWS if r[0] == "user-003")
    key = {"id": {"S": row[0]}, "timestamp": {"N": row[1]}}
    ddb.update_item(TableName=name, Key=key, UpdateExpression="SET score = :v",
                    ExpressionAttributeValues={":v": {"N": "78.000"}})
    got = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]["score"]
    assert got == {"N": "78"}, f"a score written as 78.000 reads back as {got!r}, expected {{'N': '78'}}"

def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh (id, timestamp) table seeded with the five records in one BatchWriteItem."""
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


def _scan_all(ddb, start=None, **kw) -> tuple:
    """Every page of a strongly consistent scan from ``start``: (items, Count sum, ScannedCount sum, pages)."""
    items, count, scanned, pages = [], 0, 0, 0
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
