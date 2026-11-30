"""ddb-ss-batch-get-item-resolves-a-respelled-numeric-sort-key."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-batch-get-item-resolves-a-respelled-numeric-sort-key"
GROUP = "representation"
SERVICES = ["dynamodb"]

#: Five rows under one id (HASH) and a distinct N-typed timestamp (RANGE) each; the assertions
#: derive every expected value from these at run time, so a re-typed copy would silently weaken
#: them.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetItem resolves every seeded record in one call off its N-typed sort key, canonicalising
    a key respelled with a trailing '.0' to the same record its exact spelling returns.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "rt")
    keys = [{"id": {"S": rid}, "timestamp": {"N": stamp}} for rid, stamp, *_ in _ROWS]
    respelled_id, canonical_stamp = _ROWS[2][0], _ROWS[2][1]
    keys[2] = {"id": {"S": respelled_id}, "timestamp": {"N": f"{canonical_stamp}.0"}}
    resp = ddb.batch_get_item(RequestItems={name: {"Keys": keys, "ConsistentRead": True}})
    assert resp.get("UnprocessedKeys", {}) == {}, (
        f"BatchGetItem left {resp.get('UnprocessedKeys')!r} unprocessed for a 5-key request, "
        f"well under the 100-key cap"
    )
    got = {i["id"]["S"]: i["timestamp"] for i in resp["Responses"][name]}
    want = {rid: {"N": stamp} for rid, stamp, *_ in _ROWS}
    assert got == want, (
        f"BatchGetItem returned sort keys {got!r}, expected {want!r} -- the key respelled "
        f"'{canonical_stamp}.0' must resolve to the same canonical N value as every other row"
    )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh id-HASH + timestamp-N-RANGE table, seeded with the five rows in one BatchWriteItem."""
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
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": _item(r)}} for r in _ROWS]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
