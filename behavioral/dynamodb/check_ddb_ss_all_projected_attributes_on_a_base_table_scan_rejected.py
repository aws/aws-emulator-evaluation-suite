"""ddb-ss-all-projected-attributes-on-a-base-table-scan-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-ss-all-projected-attributes-on-a-base-table-scan-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: Five status/category rows, each with every DynamoDB-typed attribute (string, numeric and
#: string). The assertions derive every expected set from these at run time, so a re-typed copy
#: would silently weaken them.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)
_GSI = "category-index"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Select=ALL_PROJECTED_ATTRIBUTES on a base-table scan (no IndexName) is rejected; the same
    value on a scan through a GSI is accepted and returns exactly what that index projects -- its
    key, the table's key and its declared NonKeyAttributes -- nothing else from the base item.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "proj")
    code, message = _error_code(lambda: ddb.scan(TableName=name, Select="ALL_PROJECTED_ATTRIBUTES"))
    assert code == "ValidationException", f"the request raised {code!r} ({message!r}), expected 'ValidationException'"
    assert message == (
        "1 validation error detected: ALL_PROJECTED_ATTRIBUTES can be used only when Querying "
        "using an IndexName"
    ), f"expected AWS's exact ValidationException message, got {message!r}"

    ok = ddb.scan(TableName=name, Select="ALL_ATTRIBUTES", ConsistentRead=True)
    assert sorted(len(i) for i in ok["Items"]) == [7] * len(_ROWS), (
        f"the ALL_ATTRIBUTES control on the base table returned attribute counts "
        f"{sorted(len(i) for i in ok['Items'])!r}"
    )

    # The same Select value, with the one thing it actually needs (an IndexName), is legal and
    # bounded to the index's own projection -- the positive control for the rejection above.
    items = _scan_index_until(ddb, name, _GSI, "ALL_PROJECTED_ATTRIBUTES", len(_ROWS))
    by_id = {i["id"]["S"]: i for i in items}
    assert sorted(by_id) == sorted(r[0] for r in _ROWS), (
        f"the {_GSI} scan returned ids {sorted(by_id)!r}, expected every seeded id"
    )
    expected_status = {r[0]: r[2] for r in _ROWS}
    for rid, item in by_id.items():
        assert set(item) == {"id", "timestamp", "category", "status"}, (
            f"{_GSI} projects only the table key, its own key and the included 'status' "
            f"attribute; item {rid} came back with {sorted(item)!r}"
        )
        assert item["status"]["S"] == expected_status[rid], (
            f"item {rid}: expected status {expected_status[rid]!r}, got {item['status']['S']!r}"
        )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh table with a `category` GSI projecting only its key and `status`, seeded with ONE
    BatchWriteItem."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbss-{short}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"},
                              {"AttributeName": "category", "AttributeType": "S"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _GSI,
            "KeySchema": [{"AttributeName": "category", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["status"]},
        }],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    _wait_for_gsi_active(ddb, name, _GSI)
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": _item(r)}} for r in _ROWS]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


def _wait_for_gsi_active(ddb, table: str, index: str, deadline_s: float = 300) -> None:
    """Block until *index* reports ACTIVE; raises rather than returning a stale status."""
    deadline = time.time() + deadline_s
    status = None
    while time.time() < deadline:
        described = ddb.describe_table(TableName=table)["Table"]
        by_name = {i["IndexName"]: i["IndexStatus"] for i in described.get("GlobalSecondaryIndexes", [])}
        status = by_name.get(index)
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"{index} never became ACTIVE within {deadline_s}s, last saw {status!r}")


def _scan_index_until(ddb, table: str, index: str, select: str, expected_count: int, deadline_s: float = 60) -> list:
    """Every item a scan through *index* returns once it converges on *expected_count* items.

    A GSI scan is eventually consistent and ConsistentRead is not legal on one, so convergence is
    polled rather than demanded on the first try.
    """
    deadline = time.time() + deadline_s
    items: list = []
    while time.time() < deadline:
        items = ddb.scan(TableName=table, IndexName=index, Select=select)["Items"]
        if len(items) >= expected_count:
            return items
        time.sleep(2)
    raise AssertionError(
        f"{index} scan never converged to {expected_count} items within {deadline_s}s, last saw "
        f"{len(items)}"
    )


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
