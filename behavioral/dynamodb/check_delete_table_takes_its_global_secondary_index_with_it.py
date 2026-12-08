"""delete-table-takes-its-global-secondary-index-with-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-table-takes-its-global-secondary-index-with-it"
GROUP = "table-lifecycle"
SERVICES = ["dynamodb"]

_INDEX = "by-colour"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _until_active(ddb, name: str) -> dict:
    """DescribeTable once the table and every index on it report ACTIVE."""
    deadline = time.monotonic() + 300
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        indexes = table.get("GlobalSecondaryIndexes", [])
        if table["TableStatus"] == "ACTIVE" and all(g["IndexStatus"] == "ACTIVE" for g in indexes):
            return table
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} not ACTIVE in 300s: {table['TableStatus']!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a table deletes its global secondary index and the index's entries: a table
    re-created under the same name without the index has no such index to query, and holds no items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.OnlineOps.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-dtgsi-")
    key = [{"AttributeName": "sku", "KeyType": "HASH"}]

    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "colour", "AttributeType": "S"},
        ],
        KeySchema=key,
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, name))
    first = _until_active(ddb, name)
    assert [g["IndexName"] for g in first.get("GlobalSecondaryIndexes", [])] == [_INDEX], (
        f"the new table lists indexes {first.get('GlobalSecondaryIndexes')!r}"
    )

    ddb.put_item(TableName=name, Item={"sku": {"S": "lamp-01"}, "colour": {"S": "teal"}})
    deadline = time.monotonic() + 60
    while True:
        hits = ddb.query(
            TableName=name, IndexName=_INDEX, KeyConditionExpression="colour = :c",
            ExpressionAttributeValues={":c": {"S": "teal"}},
        )["Items"]
        if hits:
            break
        assert time.monotonic() < deadline, "the written item never appeared in the index"
        time.sleep(1)
    assert [h["sku"]["S"] for h in hits] == ["lamp-01"], f"index query returned {hits!r}"

    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    gone = _refusal(lambda: ddb.query(
        TableName=name, IndexName=_INDEX, KeyConditionExpression="colour = :c",
        ExpressionAttributeValues={":c": {"S": "teal"}},
    ))
    assert gone == (
        "ResourceNotFoundException", "Requested resource not found"
    ), f"querying the index of the deleted table answered {gone!r}"

    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=key,
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    second = _until_active(ddb, name)
    assert "GlobalSecondaryIndexes" not in second, (
        f"the re-created table still lists indexes {second['GlobalSecondaryIndexes']!r}"
    )

    # A just re-created table may answer not-found on the data plane briefly; read until it serves.
    deadline = time.monotonic() + 60
    while True:
        try:
            left = ddb.scan(TableName=name, ConsistentRead=True)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the re-created table never served a Scan"
            time.sleep(1)
    assert left["Items"] == [] and left["Count"] == 0, (
        f"the re-created table still holds items {left['Items']!r}"
    )

    stale = _refusal(lambda: ddb.query(
        TableName=name, IndexName=_INDEX, KeyConditionExpression="colour = :c",
        ExpressionAttributeValues={":c": {"S": "teal"}},
    ))
    assert stale == (
        "ValidationException", f"The table does not have the specified index: {_INDEX}"
    ), f"querying the old index name on the re-created table answered {stale!r}"

    assert "Item" not in ddb.get_item(
        TableName=name, Key={"sku": {"S": "lamp-01"}}, ConsistentRead=True
    ), "the item written before the delete is readable from the re-created table"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
