"""ddb-ss-scan-filter-mixed-with-filter-expression-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-scan-filter-mixed-with-filter-expression-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: Five seed records: (id, timestamp, status, category, score, name, email). Every expected
#: set is derived from these at run time, so a re-typed copy would silently weaken the assertions.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two legacy parameters (ScanFilter, ConditionalOperator) alongside FilterExpression is refused,
    naming every clashing parameter on both sides; staying in one dialect still filters the status column.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "mix")
    # ConditionalOperator is only legal with two or more ScanFilter conditions, so both conditions
    # are present here: the sole violation under test is the legacy/expression family mix.
    two_conditions = {
        "status": {"AttributeValueList": [{"S": "active"}], "ComparisonOperator": "EQ"},
        "category": {"AttributeValueList": [{"S": "premium"}], "ComparisonOperator": "EQ"},
    }
    mixed_call = lambda: ddb.scan(
        TableName=name, ConditionalOperator="AND", ScanFilter=two_conditions,
        FilterExpression="#s = :a", ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":a": {"S": "active"}})
    code, message = _error_code(mixed_call)
    expected = (
        "Can not use both expression and non-expression parameters in the same request: "
        "Non-expression parameters: {ScanFilter, ConditionalOperator} Expression parameters: {FilterExpression}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"the mixed request raised {(code, message)!r}, expected {('ValidationException', expected)!r}"
    )
    legacy = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True, ConditionalOperator="AND",
                       ScanFilter=two_conditions)
    want = sum(1 for r in _ROWS if r[2] == "active" and r[3] == "premium")
    assert legacy["Count"] == want, (
        f"the ScanFilter+ConditionalOperator-only control matched {legacy['Count']!r}, expected {want}"
    )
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
