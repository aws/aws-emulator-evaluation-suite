"""ddb-ss-batch-write-with-duplicate-keys-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-batch-write-with-duplicate-keys-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: The seeded table's five records, verbatim: (id, timestamp, status, category, score, name,
#: email). The assertions derive every expected set from these at run time, so a re-typed copy
#: would silently weaken them.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchWriteItem's duplicate-key check is scoped to the full composite key: two PutRequests
    for the identical hash+range pair are rejected whole and neither lands, but two PutRequests
    that share only the hash key or only the range key are distinct items and both land.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "dup")

    code, message = _error_code(lambda: ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": dict(_item(_ROWS[0]), score={"N": "1"})}}, {"PutRequest": {"Item": dict(_item(_ROWS[0]), score={"N": "2"})}}]}))
    assert code == "ValidationException", f"the request raised {code!r} ({message!r}), expected 'ValidationException'"
    assert message == "Provided list of item keys contains duplicates", (
        f"expected the duplicate-keys refusal message, got {message!r}"
    )
    key = {"id": {"S": "user-001"}, "timestamp": {"N": "1700000000"}}
    held = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]["score"]
    assert held == {"N": _ROWS[0][4]}, (
        f"user-001's score is {held!r} after the rejected batch, expected the seeded {_ROWS[0][4]!r}"
    )

    # Same hash key, different range key: not a duplicate -- the check is on the full composite
    # key, not the partition key alone -- so both land.
    shared_hash_a = {"id": {"S": "user-001"}, "timestamp": {"N": "9000000000"}, "score": {"N": "11"}}
    shared_hash_b = {"id": {"S": "user-001"}, "timestamp": {"N": "9000000001"}, "score": {"N": "12"}}
    ok = ddb.batch_write_item(RequestItems={name: [
        {"PutRequest": {"Item": shared_hash_a}}, {"PutRequest": {"Item": shared_hash_b}}]})
    assert ok["UnprocessedItems"] == {}, f"the shared-hash batch left {ok['UnprocessedItems']!r}"
    got_a = ddb.get_item(TableName=name, Key={"id": shared_hash_a["id"], "timestamp": shared_hash_a["timestamp"]}, ConsistentRead=True)["Item"]
    assert got_a["score"] == {"N": "11"}, f"the shared-hash batch's first item scored {got_a['score']!r}, expected 11"
    got_b = ddb.get_item(TableName=name, Key={"id": shared_hash_b["id"], "timestamp": shared_hash_b["timestamp"]}, ConsistentRead=True)["Item"]
    assert got_b["score"] == {"N": "12"}, f"the shared-hash batch's second item scored {got_b['score']!r}, expected 12"

    # Same range key, different hash key: likewise not a duplicate, so both land.
    shared_range_a = {"id": {"S": "user-101"}, "timestamp": {"N": "9100000000"}, "score": {"N": "21"}}
    shared_range_b = {"id": {"S": "user-102"}, "timestamp": {"N": "9100000000"}, "score": {"N": "22"}}
    ok2 = ddb.batch_write_item(RequestItems={name: [
        {"PutRequest": {"Item": shared_range_a}}, {"PutRequest": {"Item": shared_range_b}}]})
    assert ok2["UnprocessedItems"] == {}, f"the shared-range batch left {ok2['UnprocessedItems']!r}"
    got_c = ddb.get_item(TableName=name, Key={"id": shared_range_a["id"], "timestamp": shared_range_a["timestamp"]}, ConsistentRead=True)["Item"]
    assert got_c["score"] == {"N": "21"}, f"the shared-range batch's first item scored {got_c['score']!r}, expected 21"
    got_d = ddb.get_item(TableName=name, Key={"id": shared_range_b["id"], "timestamp": shared_range_b["timestamp"]}, ConsistentRead=True)["Item"]
    assert got_d["score"] == {"N": "22"}, f"the shared-range batch's second item scored {got_d['score']!r}, expected 22"

    # The rejected batch left no trace and the two accepted batches both landed: the positive control.
    control = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True)
    expected = len(_ROWS) + 4
    assert control["Count"] == expected, (
        f"the positive control counted {control['Count']!r}, expected {expected}"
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
