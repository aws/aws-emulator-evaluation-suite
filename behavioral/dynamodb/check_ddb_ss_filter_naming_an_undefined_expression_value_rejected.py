"""ddb-ss-filter-naming-an-undefined-expression-value-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-filter-naming-an-undefined-expression-value-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email). Every expected
#: set is derived from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FilterExpression citing a placeholder absent from ExpressionAttributeValues is rejected.

    The defined placeholder filters correctly. Treating the missing value as NULL would
    return a misleading empty match.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "undef")
    code, message = _error_code(lambda: ddb.scan(TableName=name, FilterExpression="#s = :missing", ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":a": {"S": "active"}}))
    assert code == "ValidationException", f"the request raised {code!r} ({message!r}), expected 'ValidationException'"
    expected = (
        "Invalid FilterExpression: An expression attribute value used in expression is not "
        "defined; attribute value: :missing"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    ok = ddb.scan(TableName=name, Select="COUNT", FilterExpression="#s = :a",
                  ExpressionAttributeNames={"#s": "status"},
                  ExpressionAttributeValues={":a": {"S": "active"}}, ConsistentRead=True)
    want = sum(1 for r in _ROWS if r[2] == "active")
    assert ok["Count"] == want, f"the defined-placeholder filter matched {ok['Count']!r}, expected {want}"
    # The effect is absent and the table answers a legal request: the positive control.
    control = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True)
    assert control["Count"] == len(_ROWS), (
        f"the positive control counted {control['Count']!r}, expected {len(_ROWS)}"
    )



def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh table seeded with ONE BatchWriteItem."""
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


def _error_code(fn) -> tuple:
    """(code, message) of the ClientError fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
