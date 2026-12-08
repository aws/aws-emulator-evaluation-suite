"""strongly-consistent-reads-miss-an-item-once-delete-item-returns."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "strongly-consistent-reads-miss-an-item-once-delete-item-returns"
GROUP = "read-consistency"
SERVICES = ["dynamodb"]


def _await_status(ddb, table: str, budget_s: float = 120.0) -> str:
    """Poll DescribeTable until the table leaves CREATING/UPDATING; returns the status it settles at."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() >= deadline:
            raise AssertionError(f"table still {status!r} after {budget_s} s")
        time.sleep(1.0)


def _drop_table(ddb, table: str) -> None:
    """Delete the table once it accepts a delete, then wait until DescribeTable no longer finds it."""
    try:
        _await_status(ddb, table)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Once DeleteItem returns, every strongly consistent read path (GetItem, Query, BatchGetItem,
    TransactGetItems) misses the item while its sibling stays readable, and a delete guarded by
    attribute_exists on the gone item fails its condition.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.ReadConsistency.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-delread-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "owner", "AttributeType": "S"},
            {"AttributeName": "slot", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "owner", "KeyType": "HASH"},
            {"AttributeName": "slot", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    settled = _await_status(ddb, table)
    assert settled == "ACTIVE", f"the new table settled at {settled!r}"

    gone_key = {"owner": {"S": "acct-7"}, "slot": {"S": "alpha"}}
    kept_key = {"owner": {"S": "acct-7"}, "slot": {"S": "beta"}}
    gone_item = {**gone_key, "colour": {"S": "teal"}, "weight": {"N": "12"}}
    kept_item = {**kept_key, "colour": {"S": "amber"}, "weight": {"N": "30"}}
    ddb.put_item(TableName=table, Item=gone_item)
    ddb.put_item(TableName=table, Item=kept_item)

    before = ddb.get_item(TableName=table, Key=gone_key, ConsistentRead=True)
    assert before.get("Item") == gone_item, f"the written item read back as {before.get('Item')!r}"

    removed = ddb.delete_item(TableName=table, Key=gone_key, ReturnValues="ALL_OLD")
    assert removed.get("Attributes") == gone_item, (
        f"DeleteItem ALL_OLD returned {removed.get('Attributes')!r}, expected the stored item"
    )

    after = ddb.get_item(TableName=table, Key=gone_key, ConsistentRead=True)
    assert "Item" not in after, f"a consistent GetItem after DeleteItem still returned {after['Item']!r}"

    queried = ddb.query(
        TableName=table,
        KeyConditionExpression="#o = :o",
        ExpressionAttributeNames={"#o": "owner"},
        ExpressionAttributeValues={":o": {"S": "acct-7"}},
        ConsistentRead=True,
    )
    assert queried["Items"] == [kept_item], (
        f"a consistent Query of the partition returned {queried['Items']!r}, expected only the sibling"
    )

    pending = {table: {"Keys": [gone_key, kept_key], "ConsistentRead": True}}
    batch_items: list = []
    for _ in range(5):
        answer = ddb.batch_get_item(RequestItems=pending)
        batch_items.extend(answer["Responses"].get(table, []))
        pending = answer.get("UnprocessedKeys") or {}
        if not pending:
            break
        time.sleep(1.0)
    assert not pending, f"BatchGetItem left keys unprocessed after 5 rounds: {pending!r}"
    assert batch_items == [kept_item], (
        f"a consistent BatchGetItem of both keys returned {batch_items!r}, expected only the sibling"
    )

    txn = ddb.transact_get_items(
        TransactItems=[
            {"Get": {"TableName": table, "Key": gone_key}},
            {"Get": {"TableName": table, "Key": kept_key}},
        ]
    )["Responses"]
    assert "Item" not in txn[0], f"TransactGetItems still returned the deleted item: {txn[0]!r}"
    assert txn[1].get("Item") == kept_item, f"TransactGetItems read the sibling as {txn[1]!r}"

    guarded = _refusal(
        lambda: ddb.delete_item(
            TableName=table,
            Key=gone_key,
            ConditionExpression="attribute_exists(#o)",
            ExpressionAttributeNames={"#o": "owner"},
        )
    )
    assert guarded == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a delete guarded by attribute_exists on the deleted item answered {guarded!r}"
    )

    sibling = ddb.get_item(TableName=table, Key=kept_key, ConsistentRead=True)
    assert sibling.get("Item") == kept_item, f"the sibling item read back as {sibling.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
