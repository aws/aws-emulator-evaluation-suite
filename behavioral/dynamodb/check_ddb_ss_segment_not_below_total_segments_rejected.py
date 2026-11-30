"""ddb-ss-segment-not-below-total-segments-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-segment-not-below-total-segments-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email).
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


#: The exact message AWS returns for the rejected request; Segment == TotalSegments here.
_SEG, _TOTAL = 2, 2
_EXPECTED_MESSAGE = "The Segment parameter is zero-based and must be less than parameter TotalSegments"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Segment must be strictly below TotalSegments on a Scan; a request naming a table that does
    not exist at all is refused for the SAME reason, so the parameter is validated before the
    table name is resolved.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Scan.html
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "seg")
    # Positive control: a well-formed parallel scan on the same table succeeds.
    control = ddb.scan(TableName=name, Segment=0, TotalSegments=2, ConsistentRead=True)
    assert control["Count"] >= 1, f"a valid parallel scan returned Count {control['Count']!r}, expected at least 1"

    code, message = _error_code(lambda: ddb.scan(TableName=name, Segment=_SEG, TotalSegments=_TOTAL))
    assert (code, message) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"the request raised {(code, message)!r}, expected {('ValidationException', _EXPECTED_MESSAGE)!r}"
    )
    # The effect is absent: the table still answers a legal request with every row.
    after = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True)
    assert after["Count"] == len(_ROWS), (
        f"after the rejected scan, COUNT read {after['Count']!r}, expected {len(_ROWS)}"
    )

    # Ordering: the identical out-of-range Segment/TotalSegments against a table that does not
    # exist at all is refused the SAME way, not with ResourceNotFoundException -- the parameter
    # shape is validated before DynamoDB resolves the table name.
    missing = ctx.unique_name("sim2real-ddbss-missing-")
    missing_code, missing_message = _error_code(
        lambda: ddb.scan(TableName=missing, Segment=_SEG, TotalSegments=_TOTAL)
    )
    assert (missing_code, missing_message) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"the same out-of-range request against a nonexistent table raised "
        f"{(missing_code, missing_message)!r}, expected the identical "
        f"{('ValidationException', _EXPECTED_MESSAGE)!r}"
    )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh table under a unique name, seeded with ONE BatchWriteItem."""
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
