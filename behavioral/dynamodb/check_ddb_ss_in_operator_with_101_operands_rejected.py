"""ddb-ss-in-operator-with-101-operands-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-in-operator-with-101-operands-rejected"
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
    """An IN list of 101 operands is rejected; 100 operands is the accepted boundary and still matches.

    IN accepts at most 100 operands. The 100-operand control proves the boundary is the limit
    and not a general refusal of long IN lists.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "in101")
    operand_count = 101
    code, message = _error_code(lambda: ddb.scan(TableName=name, FilterExpression="#s IN (" + ", ".join(f":v{i}" for i in range(operand_count)) + ")", ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={f":v{i}": {"S": f"x{i}"} for i in range(operand_count)}))
    expected = ("ValidationException",
                f"Invalid FilterExpression: The IN operator is provided with too many operands; number of operands: {operand_count}")
    assert (code, message) == expected, f"the {operand_count}-operand IN raised {(code, message)!r}, expected {expected!r}"
    vals = {f":v{i}": {"S": "active" if i == 0 else f"x{i}"} for i in range(100)}
    ok = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True,
                  FilterExpression="#s IN (" + ", ".join(vals) + ")",
                  ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues=vals)
    want = sum(1 for r in _ROWS if r[2] == "active")
    assert ok["Count"] == want, f"the 100-operand IN matched {ok['Count']!r}, expected {want}"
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
