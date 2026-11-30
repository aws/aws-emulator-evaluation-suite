"""ddb-ss-not-binds-tighter-than-and-in-filter-expressions."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-not-binds-tighter-than-and-in-filter-expressions"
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
    """Unparenthesised `NOT #s = :a AND #c = :b` filters as `(NOT #s = :a) AND #c = :b`, not as `NOT (... AND ...)`.

    DynamoDB evaluates NOT before AND, so a status exclusion combined with a category match keeps only the basic, non-active records.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "not")
    common = dict(ExpressionAttributeNames={"#s": "status", "#c": "category"},
                  ExpressionAttributeValues={":a": {"S": "active"}, ":b": {"S": "basic"}})
    tight = sorted(r[0] for r in _ROWS if r[2] != "active" and r[3] == "basic")
    loose = sorted(r[0] for r in _ROWS if not (r[2] == "active" and r[3] == "basic"))
    assert tight != loose, f"the seed cannot tell the two parses apart: both give {tight!r}"

    bare, count, scanned, _p = _scan_all(ddb, TableName=name, FilterExpression="NOT #s = :a AND #c = :b",
                                         **common)
    assert _ids(bare) == tight, (
        f"`NOT #s = :a AND #c = :b` returned {_ids(bare)!r}, expected {tight!r} (NOT binds first); "
        f"the NOT-over-AND parse would give {loose!r}"
    )
    assert (count, scanned) == (len(tight), len(_ROWS)), (
        f"the unparenthesised filter reported Count {count!r} / ScannedCount {scanned!r}, expected "
        f"{len(tight)} / {len(_ROWS)}"
    )
    grouped, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression="NOT (#s = :a AND #c = :b)",
                                    **common)
    assert _ids(grouped) == loose, (
        f"`NOT (#s = :a AND #c = :b)` returned {_ids(grouped)!r}, expected {loose!r}"
    )
    swapped, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression="#c = :b AND NOT #s = :a",
                                    **common)
    assert _ids(swapped) == tight, (
        f"`#c = :b AND NOT #s = :a` returned {_ids(swapped)!r}, expected {tight!r}: AND commutes"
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
