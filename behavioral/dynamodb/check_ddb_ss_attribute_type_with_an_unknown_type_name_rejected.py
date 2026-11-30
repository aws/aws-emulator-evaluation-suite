"""ddb-ss-attribute-type-with-an-unknown-type-name-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-attribute-type-with-an-unknown-type-name-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: The five seeded records:
#: (id, timestamp, status, category, score, name, email). The assertions derive every expected
#: set from these at run time, so a re-typed copy would silently weaken them.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)

#: The ten DynamoDB attribute type descriptors; attribute_type's second operand is checked against
#: exactly this closed set.
_VALID_TYPES = frozenset({"S", "SS", "N", "NS", "B", "BS", "BOOL", "NULL", "L", "M"})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type's type operand is matched case-sensitively against the ten type descriptors.

    A name outside that set -- including a lower- or mixed-case spelling of a real one -- is an
    invalid expression, not a predicate that is false everywhere; `N` is accepted and matches all five.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "atyp")

    def rejected(type_name: str) -> None:
        code, message = _error_code(lambda: ddb.scan(
            TableName=name, Select="COUNT", FilterExpression="attribute_type(score, :t)",
            ExpressionAttributeValues={":t": {"S": type_name}}))
        assert code == "ValidationException", (
            f"{type_name!r} raised {code!r} ({message!r}), expected 'ValidationException'"
        )
        want_head = (
            f"Invalid FilterExpression: Invalid attribute type name found; type: {type_name}, "
            "valid types: {"
        )
        assert message[: len(want_head)] == want_head and message[-1:] == "}", (
            f"{type_name!r} raised message {message!r}, expected it wrapped by {want_head!r} and '}}'"
        )
        # The ten type names are fixed, but their listed order is not: two replays of the same
        # request returned them in different orders, so the set, not the string, is the invariant.
        assert frozenset(message[len(want_head) : -1].split(",")) == _VALID_TYPES, (
            f"{type_name!r} raised message {message!r}, expected it to name exactly "
            f"{sorted(_VALID_TYPES)}"
        )

    rejected("XX")
    # "n" is a real type letter, lower-cased: the ten descriptors are matched case-sensitively, not
    # folded, so a real type name spelled wrong is refused exactly like a wholly unknown one.
    rejected("n")

    ok = ddb.scan(TableName=name, Select="COUNT", FilterExpression="attribute_type(score, :t)",
                  ExpressionAttributeValues={":t": {"S": "N"}}, ConsistentRead=True)
    assert ok["Count"] == len(_ROWS), f"attribute_type(score, N) matched {ok['Count']!r}, expected {len(_ROWS)}"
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
