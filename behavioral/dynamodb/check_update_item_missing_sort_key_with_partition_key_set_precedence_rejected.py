"""update-item-missing-sort-key-with-partition-key-set-precedence-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-missing-sort-key-with-partition-key-set-precedence-rejected"
GROUP = "item_crud"
SERVICES = ["dynamodb"]

KEY_MISMATCH = ("ValidationException", "The provided key element does not match the schema")
KEY_IMMUTABLE = (
    "ValidationException",
    "One or more parameter values were invalid: Cannot update attribute pk. "
    "This attribute is part of the key",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the UpdateItem was expected to be refused but succeeded: {result!r}")


@tags("axis:precedence", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem whose Key omits the sort key and whose SET targets the partition key is
    refused for the key mismatch; the losing key-attribute-update refusal is not reported.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-updprec-")

    ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    full_key = {"pk": {"S": "order-7"}, "sk": {"S": "line-1"}}
    partial_key = {"pk": {"S": "order-7"}}
    ddb.put_item(TableName=table, Item={**full_key, "qty": {"N": "1"}})

    def update(key, expression, values):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression=expression, ExpressionAttributeValues=values
        )

    set_qty = ("SET qty = :q", {":q": {"N": "2"}})
    set_pk = ("SET pk = :p", {":p": {"S": "order-8"}})

    alone_key = _refusal(lambda: update(partial_key, *set_qty))
    assert alone_key == KEY_MISMATCH, f"partial key alone was refused with {alone_key!r}"
    alone_set = _refusal(lambda: update(full_key, *set_pk))
    assert alone_set == KEY_IMMUTABLE, f"SET on the partition key alone was refused with {alone_set!r}"

    both = _refusal(lambda: update(partial_key, *set_pk))
    assert both == KEY_MISMATCH, (
        f"with both defects UpdateItem answered {both!r}, expected the key mismatch {KEY_MISMATCH!r}"
    )

    stored = ddb.get_item(TableName=table, Key=full_key, ConsistentRead=True).get("Item")
    assert stored == {**full_key, "qty": {"N": "1"}}, f"the refused updates changed the item: {stored!r}"
    moved = ddb.get_item(
        TableName=table, Key={"pk": {"S": "order-8"}, "sk": {"S": "line-1"}}, ConsistentRead=True
    )
    assert "Item" not in moved, f"a refused partition-key SET created an item: {moved.get('Item')!r}"

    update(full_key, *set_qty)
    after = ddb.get_item(TableName=table, Key=full_key, ConsistentRead=True).get("Item")
    assert after == {**full_key, "qty": {"N": "2"}}, (
        f"with the full key and a non-key SET the update should apply; the item reads {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
