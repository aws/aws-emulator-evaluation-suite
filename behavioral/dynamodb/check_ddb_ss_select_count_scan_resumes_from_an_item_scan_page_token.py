"""ddb-ss-select-count-scan-resumes-from-an-item-scan-page-token."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-select-count-scan-resumes-from-an-item-scan-page-token"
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
    """A Select=COUNT scan started from an item scan's LastEvaluatedKey counts exactly the records after that page.

    The key is a table position independent of Select, so a caller can page items and count the remainder without re-reading it.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "cnt")
    first = ddb.scan(TableName=name, Limit=2, ConsistentRead=True)
    token = first.get("LastEvaluatedKey")
    assert token is not None and first["Count"] == 2, (
        f"a Limit=2 item scan of {len(_ROWS)} records returned Count {first['Count']!r} and "
        f"LastEvaluatedKey {token!r}, expected 2 items and a key"
    )

    counted = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True, ExclusiveStartKey=token)
    assert (counted["Count"], counted["ScannedCount"]) == (len(_ROWS) - 2, len(_ROWS) - 2), (
        f"a COUNT scan resumed from the item page's key reported Count {counted['Count']!r} / "
        f"ScannedCount {counted['ScannedCount']!r}, expected {len(_ROWS) - 2} each"
    )
    assert "Items" not in counted and "LastEvaluatedKey" not in counted, (
        f"the resumed COUNT scan returned keys {sorted(counted)!r}; it must carry neither Items nor "
        f"a LastEvaluatedKey once the table is exhausted"
    )

    rest, _c, _s, _p = _scan_all(ddb, start=token, TableName=name)
    assert len(rest) == counted["Count"], (
        f"the item walk from the same key returned {len(rest)} records, the COUNT scan "
        f"{counted['Count']!r}"
    )
    assert sorted([i["id"]["S"] for i in first["Items"]] + [i["id"]["S"] for i in rest]) == sorted(
        r[0] for r in _ROWS), (
        f"the first page {_ids(first['Items'])!r} and the remainder {_ids(rest)!r} do not partition "
        f"the {len(_ROWS)} ids"
    )

    active = sum(1 for i in rest if i["status"]["S"] == "active")
    filtered = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True, ExclusiveStartKey=token,
                        FilterExpression="#s = :a", ExpressionAttributeNames={"#s": "status"},
                        ExpressionAttributeValues={":a": {"S": "active"}})
    assert (filtered["Count"], filtered["ScannedCount"]) == (active, len(_ROWS) - 2), (
        f"a filtered COUNT scan from the key reported Count {filtered['Count']!r} / ScannedCount "
        f"{filtered['ScannedCount']!r}, expected {active} / {len(_ROWS) - 2}"
    )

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
