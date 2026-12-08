"""scan-gsi-named-without-its-base-table-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-gsi-named-without-its-base-table-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

# Rows written to the base table; only those carrying "region" appear in the sparse index.
_ROWS = (
    ("order-1", "north"),
    ("order-2", "south"),
    ("order-3", None),
)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone(fn, *codes):
    """A teardown running ``fn`` that treats only the named not-found codes as done."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_table(ddb, name) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _index_scan_ids(ddb, table, index):
    """Partition keys a full Scan of ``index`` on ``table`` returns, following LastEvaluatedKey."""
    ids, start = [], None
    while True:
        kwargs = {"TableName": table, "IndexName": index}
        if start:
            kwargs["ExclusiveStartKey"] = start
        page = ddb.scan(**kwargs)
        ids.extend(item["orderId"]["S"] for item in page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return sorted(ids)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Scan of a global secondary index names the base table and the index: with both it reads
    the sparse index, while naming the index alone as TableName is refused as a missing table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-scangsi-")
    index = ctx.unique_name("sim2real-byregion-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "orderId", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "orderId", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[
            {
                "IndexName": index,
                "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for order_id, region in _ROWS:
        item = {"orderId": {"S": order_id}}
        if region:
            item["region"] = {"S": region}
        ddb.put_item(TableName=table, Item=item)

    # The index is updated asynchronously; poll until the two indexed rows are visible.
    want = ["order-1", "order-2"]
    deadline = time.monotonic() + min(120.0, max(10.0, ctx.time_left() - 60.0))
    while True:
        seen = _index_scan_ids(ddb, table, index)
        if seen == want:
            break
        assert time.monotonic() < deadline, (
            f"a Scan naming the table and its index returned {seen!r}, expected {want!r}"
        )
        time.sleep(1)

    code, message = _refusal(lambda: ddb.scan(TableName=index))
    assert (code, message) == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a Scan naming only the index as TableName gave {(code, message)!r}"
    )

    # The refusal reads nothing and creates nothing: no table carries the index's name.
    code, message = _refusal(lambda: ddb.describe_table(TableName=index))
    assert code == "ResourceNotFoundException", f"DescribeTable of the index name gave {code!r}"
    assert message.startswith("Requested resource not found: Table: ") and message.endswith(
        " not found"
    ), f"DescribeTable of the index name gave the message {message!r}"

    base = ddb.scan(TableName=table, ConsistentRead=True)
    base_ids = sorted(item["orderId"]["S"] for item in base["Items"])
    assert base_ids == ["order-1", "order-2", "order-3"], (
        f"a Scan of the base table alone returned {base_ids!r}, expected all three rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
