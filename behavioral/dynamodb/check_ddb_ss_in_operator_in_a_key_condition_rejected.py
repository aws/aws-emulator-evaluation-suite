"""ddb-ss-in-operator-in-a-key-condition-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-in-operator-in-a-key-condition-rejected"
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IN is legal in a FilterExpression but refused ValidationException in a Query's KeyConditionExpression.

    A key condition names exactly one partition key value; fetching several records takes one equality query per key.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "inkey")
    targets = ("user-002", "user-004")
    vals = {":a": {"S": targets[0]}, ":b": {"S": targets[1]}}
    want = sorted(r[0] for r in _ROWS if r[0] in targets)
    assert want == list(targets), f"the seed should hold both target ids, found {want!r}"

    filtered = _ids(_scan_all(ddb, TableName=name, FilterExpression="id IN (:a, :b)",
                              ExpressionAttributeValues=vals))
    assert filtered == want, f"the IN filter control returned {filtered!r}, expected {want!r}"

    got = _error(lambda: ddb.query(TableName=name, KeyConditionExpression="id IN (:a, :b)",
                                   ExpressionAttributeValues=vals))
    expected = ("ValidationException",
                "Invalid KeyConditionExpression: Invalid operator used in KeyConditionExpression")
    assert got == expected, f"IN in a key condition was answered {got!r}, expected {expected!r}"

    per_key = sorted(i["id"]["S"] for v in vals.values()
                     for i in ddb.query(TableName=name, ConsistentRead=True,
                                        KeyConditionExpression="id = :a",
                                        ExpressionAttributeValues={":a": v})["Items"])
    assert per_key == want, f"one equality query per key returned {per_key!r}, expected {want!r}"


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


def _error(fn) -> tuple:
    """The (code, message) fn() raises; an AssertionError when it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
