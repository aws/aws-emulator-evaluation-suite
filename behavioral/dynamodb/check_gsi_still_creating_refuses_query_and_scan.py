"""gsi-still-creating-refuses-query-and-scan."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gsi-still-creating-refuses-query-and-scan"
GROUP = "gsi"
SERVICES = ["dynamodb"]

_ITEMS = 50
_INDEX = "by-g"
#: Bounds the wait for the GSI backfill over _ITEMS rows to reach ACTIVE.
_INDEX_ACTIVE_DEADLINE_S = 1200.0


def expect_error(fn, code: str, message: str) -> None:
    """Asserts ``fn`` raises exactly (code, message). An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _load(ddb, table: str) -> None:
    """Writes the _ITEMS rows in BatchWriteItem calls of 25, resending unprocessed rows up to 10 times."""
    rows = [{"PutRequest": {"Item": {"pk": {"S": f"k{i:03d}"}, "g": {"S": "G"}}}} for i in range(_ITEMS)]
    for start in range(0, len(rows), 25):
        pending = {table: rows[start:start + 25]}
        for attempt in range(10):
            pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
            if not pending:
                break
            time.sleep(min(2.0, 0.2 * 2 ** attempt))
        assert not pending, f"BatchWriteItem left rows unprocessed after 10 attempts: {pending!r}"


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _index(ddb, table):
    gsis = ddb.describe_table(TableName=table)["Table"].get("GlobalSecondaryIndexes", [])
    return next((g for g in gsis if g["IndexName"] == _INDEX), None)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A GSI added with UpdateTable cannot be queried or scanned while its IndexStatus is CREATING:
    both reads are refused as if the index did not exist, and it serves them once ACTIVE.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.OnlineOps.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-gsicr-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    _load(ddb, table)

    ddb.update_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "g", "AttributeType": "S"}],
        GlobalSecondaryIndexUpdates=[{"Create": {
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "g", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }}],
    )
    status = _index(ddb, table)["IndexStatus"]
    assert status == "CREATING", f"right after UpdateTable the index is {status!r}, expected CREATING"
    query = lambda: ddb.query(  # noqa: E731
        TableName=table, IndexName=_INDEX, KeyConditionExpression="g = :g",
        ExpressionAttributeValues={":g": {"S": "G"}}, Select="COUNT")
    _NO_SUCH_INDEX = ("ValidationException", f"The table does not have the specified index: {_INDEX}")
    expect_error(query, *_NO_SUCH_INDEX)
    expect_error(lambda: ddb.scan(TableName=table, IndexName=_INDEX, Select="COUNT"), *_NO_SUCH_INDEX)

    deadline = time.monotonic() + _budget_s(ctx, _INDEX_ACTIVE_DEADLINE_S)
    while _index(ddb, table)["IndexStatus"] != "ACTIVE":
        assert time.monotonic() < deadline, "the index never became ACTIVE"
        time.sleep(2)
    count = query()["Count"]
    assert count == _ITEMS, f"the ACTIVE index counts {count} items for g=G, expected {_ITEMS}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
