"""create-table-gsi-key-type-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-gsi-key-type-outside-enum-rejected"
GROUP = "secondary-index"
SERVICES = ["dynamodb"]

_INDEX_QUERY_TIMEOUT_S = 120


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _drop(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _table_spec(name, sort_key_type):
    return dict(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "orderId", "AttributeType": "S"},
            {"AttributeName": "store", "AttributeType": "S"},
            {"AttributeName": "placedAt", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "orderId", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": "store-by-time",
            "KeySchema": [
                {"AttributeName": "store", "KeyType": "HASH"},
                {"AttributeName": "placedAt", "KeyType": sort_key_type},
            ],
            "Projection": {"ProjectionType": "ALL"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A GSI key element whose KeyType is outside HASH/RANGE refuses the whole CreateTable, while
    the RANGE twin builds an index that serves its sort key in ascending order.
    """
    ddb = ctx.client("dynamodb")
    refused = ctx.unique_name("sim2real-ddb-gsikt-bad-")
    twin = ctx.unique_name("sim2real-ddb-gsikt-ok-")

    # Registered first so a target that wrongly accepts the refused spec still removes the table.
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, refused), "ResourceNotFoundException"))
    got = _refusal(lambda: ddb.create_table(**_table_spec(refused, "SORT")))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'SORT' at "
        "'globalSecondaryIndexes.1.member.keySchema.2.member.keyType' failed to satisfy "
        "constraint: Member must satisfy enum value set: [HASH, RANGE]",
    ), f"a GSI KeyType of 'SORT' answered {got!r}"

    missing = _refusal(lambda: ddb.describe_table(TableName=refused))
    assert missing == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {refused} not found",
    ), f"after the refused CreateTable, DescribeTable answered {missing!r}"

    ddb.create_table(**_table_spec(twin, "RANGE"))
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, twin), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=twin, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    indexes = ddb.describe_table(TableName=twin)["Table"]["GlobalSecondaryIndexes"]
    schemas = {i["IndexName"]: i["KeySchema"] for i in indexes}
    assert schemas == {"store-by-time": [
        {"AttributeName": "store", "KeyType": "HASH"},
        {"AttributeName": "placedAt", "KeyType": "RANGE"},
    ]}, f"the RANGE twin's GSI key schema came back as {schemas!r}"

    writes = [("o-3", "north", "2026-03-01"), ("o-1", "north", "2026-01-15"),
              ("o-2", "north", "2026-02-07"), ("o-4", "south", "2026-01-01")]
    for order, store, placed in writes:
        ddb.put_item(TableName=twin, Item={
            "orderId": {"S": order}, "store": {"S": store}, "placedAt": {"S": placed},
        })

    # A GSI is updated asynchronously: poll until every north order is visible through it.
    deadline = time.monotonic() + _INDEX_QUERY_TIMEOUT_S
    seen = []
    while True:
        page = ddb.query(
            TableName=twin, IndexName="store-by-time",
            KeyConditionExpression="#store = :s AND placedAt >= :from",
            ExpressionAttributeNames={"#store": "store"},
            ExpressionAttributeValues={":s": {"S": "north"}, ":from": {"S": "2026-01-01"}},
        )
        seen = [(i["placedAt"]["S"], i["orderId"]["S"]) for i in page["Items"]]
        if len(seen) >= 3 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == [("2026-01-15", "o-1"), ("2026-02-07", "o-2"), ("2026-03-01", "o-3")], (
        f"the GSI query for store 'north' returned {seen!r}, expected its three orders by placedAt"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
