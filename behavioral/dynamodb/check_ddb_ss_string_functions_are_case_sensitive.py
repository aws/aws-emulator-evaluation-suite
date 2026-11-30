"""ddb-ss-string-functions-are-case-sensitive."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-string-functions-are-case-sensitive"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: The source estate's five seeded records, verbatim: (id, timestamp, status, category, score,
#: name, email). The assertions derive every expected set from these at run time, so a re-typed
#: copy would silently weaken them.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with and contains compare strings byte-for-byte, not case-folded: an upper-case name
    prefix matches, its lower-case spelling matches nothing, and contains finds a substring anywhere.

    An emulator that case-folds values, or implements contains as begins_with, changes these result sets.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "str")

    def ids(expr, attr, value):
        items, _c, _s, _p = _scan_all(ddb, TableName=name, FilterExpression=expr,
                                      ExpressionAttributeNames={"#a": attr},
                                      ExpressionAttributeValues={":v": {"S": value}})
        return _ids(items)

    cases = (
        ("begins_with(#a, :v)", "name", "J", sorted(r[0] for r in _ROWS if r[5].startswith("J"))),
        ("begins_with(#a, :v)", "name", "j", []),
        ("begins_with(#a, :v)", "email", "j", sorted(r[0] for r in _ROWS if r[6].startswith("j"))),
        ("contains(#a, :v)", "name", "o", sorted(r[0] for r in _ROWS if "o" in r[5])),
    )
    assert [len(c[3]) for c in cases] == [2, 0, 2, 3], f"seed-derived expectations moved: {cases!r}"
    for expr, attr, value, expected in cases:
        got = ids(expr, attr, value)
        assert got == expected, f"{expr} on {attr} with {value!r} returned {got!r}, expected {expected!r}"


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
