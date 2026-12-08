"""recreated-table-does-not-inherit-deleted-tables-gsi-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-table-does-not-inherit-deleted-tables-gsi-rejected"
GROUP = "secondary-indexes"
SERVICES = ["dynamodb"]

_INDEX = "by-colour"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _make_table(ddb, name: str, with_index: bool) -> str:
    attrs = [{"AttributeName": "pk", "AttributeType": "S"}]
    extra = {}
    if with_index:
        attrs.append({"AttributeName": "colour", "AttributeType": "S"})
        extra["GlobalSecondaryIndexes"] = [{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }]
    return ddb.create_table(
        TableName=name,
        AttributeDefinitions=attrs,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        **extra,
    )["TableDescription"]["TableArn"]


def _wait_active(ddb, name: str, budget_s: float = 300.0) -> dict:
    """DescribeTable once the table and every index on it are ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        indexes = table.get("GlobalSecondaryIndexes", [])
        if table["TableStatus"] == "ACTIVE" and all(
            i["IndexStatus"] == "ACTIVE" for i in indexes
        ):
            return table
        if time.monotonic() > deadline:
            raise AssertionError(f"table not ACTIVE after {budget_s}s: {table['TableStatus']!r}")
        time.sleep(2)


def _index_keys(ddb, name: str, colour: str, budget_s: float = 60.0) -> list:
    """The pk values a GSI query for ``colour`` returns once the indexed item has propagated."""
    deadline = time.monotonic() + budget_s
    while True:
        items = ddb.query(
            TableName=name,
            IndexName=_INDEX,
            KeyConditionExpression="colour = :c",
            ExpressionAttributeValues={":c": {"S": colour}},
        )["Items"]
        if items:
            return sorted(i["pk"]["S"] for i in items)
        if time.monotonic() > deadline:
            raise AssertionError(f"the GSI never returned the item written {budget_s}s earlier")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteTable deletes the table's global secondary indexes with it: a table re-created under
    the same name without one describes no GSI, and a Query naming the old index is refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteTable.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-gsidrop-")

    arn_shape = rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(name)}"
    first_arn = _make_table(ddb, name, with_index=True)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    assert re.fullmatch(arn_shape, first_arn), f"CreateTable returned TableArn {first_arn!r}"
    first = _wait_active(ddb, name)
    assert [i["IndexName"] for i in first.get("GlobalSecondaryIndexes", [])] == [_INDEX], (
        f"the first table describes indexes {first.get('GlobalSecondaryIndexes')!r}"
    )

    ddb.put_item(TableName=name, Item={"pk": {"S": "item-1"}, "colour": {"S": "teal"}})
    keys = _index_keys(ddb, name, "teal")
    assert keys == ["item-1"], f"the GSI query on the first table returned {keys!r}"

    _drop_table(ddb, name)

    _make_table(ddb, name, with_index=False)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    second = _wait_active(ddb, name)
    assert "GlobalSecondaryIndexes" not in second, (
        f"the re-created table describes indexes {second.get('GlobalSecondaryIndexes')!r}"
    )
    assert re.fullmatch(arn_shape, second["TableArn"]), (
        f"the re-created table's ARN does not name it: {second['TableArn']!r}"
    )

    got = _refusal(lambda: ddb.query(
        TableName=name,
        IndexName=_INDEX,
        KeyConditionExpression="colour = :c",
        ExpressionAttributeValues={":c": {"S": "teal"}},
    ))
    assert got == (
        "ValidationException",
        f"The table does not have the specified index: {_INDEX}",
    ), f"a Query naming the deleted table's index answered {got!r}"

    left = ddb.scan(TableName=name, ConsistentRead=True)
    assert left["Items"] == [] and left["Count"] == 0, (
        f"the re-created table still holds items: {left['Items']!r}"
    )

    ddb.put_item(TableName=name, Item={"pk": {"S": "item-2"}, "colour": {"S": "teal"}})
    back = ddb.get_item(TableName=name, Key={"pk": {"S": "item-2"}}, ConsistentRead=True)
    assert back.get("Item") == {"pk": {"S": "item-2"}, "colour": {"S": "teal"}}, (
        f"the base-table read on the re-created table returned {back.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
