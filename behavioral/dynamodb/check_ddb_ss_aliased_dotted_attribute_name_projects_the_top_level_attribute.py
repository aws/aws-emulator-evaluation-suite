"""ddb-ss-aliased-dotted-attribute-name-projects-the-top-level-attribute."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-aliased-dotted-attribute-name-projects-the-top-level-attribute"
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
    """A projection alias whose value is `tier.previous` names the top-level attribute with that dotted name, not a path.

    The path `#t.#p` instead reads `previous` inside the `tier` map, so each projection reaches a different record.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ExpressionAttributeNames.html
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "dot")
    flat, nested = (next(r for r in _ROWS if r[0] == rid) for rid in ("user-002", "user-004"))
    ddb.update_item(TableName=name, Key={"id": {"S": flat[0]}, "timestamp": {"N": flat[1]}},
                    UpdateExpression="SET #tp = :v", ExpressionAttributeNames={"#tp": "tier.previous"},
                    ExpressionAttributeValues={":v": {"S": "gold"}})
    ddb.update_item(TableName=name, Key={"id": {"S": nested[0]}, "timestamp": {"N": nested[1]}},
                    UpdateExpression="SET #t = :m", ExpressionAttributeNames={"#t": "tier"},
                    ExpressionAttributeValues={":m": {"M": {"previous": {"S": "silver"}}}})

    stored = ddb.get_item(TableName=name, Key={"id": {"S": flat[0]}, "timestamp": {"N": flat[1]}},
                          ConsistentRead=True)["Item"]
    assert stored.get("tier.previous") == {"S": "gold"} and "tier" not in stored, (
        f"{flat[0]!r} stores {sorted(stored)!r}; SET #tp with #tp='tier.previous' must create one "
        f"top-level attribute named 'tier.previous', not a 'tier' map"
    )

    items, count, _s, _p = _scan_all(ddb, TableName=name, ProjectionExpression="id, #tp",
                                     ExpressionAttributeNames={"#tp": "tier.previous"})
    got = {i["id"]["S"]: {k: v for k, v in i.items() if k != "id"} for i in items}
    want = {r[0]: ({"tier.previous": {"S": "gold"}} if r is flat else {}) for r in _ROWS}
    assert (count, got) == (len(_ROWS), want), (
        f"projecting the dotted name returned Count {count!r} and {got!r}, expected {len(_ROWS)} "
        f"and {want!r}"
    )

    items, count, _s, _p = _scan_all(ddb, TableName=name, ProjectionExpression="id, #t.#p",
                                     ExpressionAttributeNames={"#t": "tier", "#p": "previous"})
    got = {i["id"]["S"]: {k: v for k, v in i.items() if k != "id"} for i in items}
    want = {r[0]: ({"tier": {"M": {"previous": {"S": "silver"}}}} if r is nested else {}) for r in _ROWS}
    assert (count, got) == (len(_ROWS), want), (
        f"projecting the path tier.previous returned Count {count!r} and {got!r}, expected "
        f"{len(_ROWS)} and {want!r}"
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
