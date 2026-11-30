"""ddb-ss-string-filter-comparisons-order-by-bytes-with-prefix-first."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-string-filter-comparisons-order-by-bytes-with-prefix-first"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email). The assertions
#: derive every expected set from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """String comparisons in a filter order by UTF-8 bytes: upper case sorts before lower case, and a prefix sorts before its extensions.

    So `name BETWEEN 'A' AND 'C'` excludes 'Charlie Davis' and `name < 'a'` holds for every capitalised name.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "ord")
    col = {"name": 5, "email": 6, "status": 2}

    def derive(attr, test):
        return sorted(r[0] for r in _ROWS if test(r[col[attr]].encode("utf-8")))

    cases = (
        ("#x BETWEEN :lo AND :hi", "name", {":lo": "A", ":hi": "C"},
         derive("name", lambda b: b"A" <= b <= b"C")),
        ("#x < :lo", "name", {":lo": "a"}, derive("name", lambda b: b < b"a")),
        ("#x >= :lo", "name", {":lo": "j"}, derive("name", lambda b: b >= b"j")),
        ("#x >= :lo", "email", {":lo": "j"}, derive("email", lambda b: b >= b"j")),
        ("#x > :lo", "status", {":lo": "inactive"}, derive("status", lambda b: b > b"inactive")),
    )
    sizes = [len(c[3]) for c in cases]
    assert sizes == [2, 5, 0, 2, 2], f"the seed-derived expectations moved: {sizes!r}"
    for expr, attr, vals, want in cases:
        got = _ids(_scan_all(ddb, TableName=name, FilterExpression=expr,
                             ExpressionAttributeNames={"#x": attr},
                             ExpressionAttributeValues={k: {"S": v} for k, v in vals.items()}))
        assert got == want, f"{expr} on {attr} with {vals!r} returned {got!r}, expected {want!r}"


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str, extra=None) -> str:
    """A fresh tagged table keyed id + timestamp, seeded in one BatchWriteItem; ``extra`` adds attributes by id."""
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
    items = [{**_item(r), **(extra or {}).get(r[0], {})} for r in _ROWS]
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": i}} for i in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


def _ids(items) -> list:
    """The sorted id of every returned item."""
    return sorted(i["id"]["S"] for i in items)


def _scan_all(ddb, **kw) -> list:
    """Every item of a strongly consistent scan, across pages."""
    items, start = [], None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(ConsistentRead=True, **kw, **extra)
        items.extend(page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return items


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
