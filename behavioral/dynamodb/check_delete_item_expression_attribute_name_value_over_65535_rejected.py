"""delete-item-expression-attribute-name-value-over-65535-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-item-expression-attribute-name-value-over-65535-rejected'
GROUP = 'expression-names'
SERVICES = ['dynamodb']


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is a failure of its own."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"DeleteItem was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteItem refuses an expression attribute name 65536 characters long and keeps the item,
    while a 65535-character name in the same condition is accepted and the item is deleted.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-eanlen-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"doc": {"S": "draft-7"}}
    ddb.put_item(TableName=table, Item={**key, "state": {"S": "open"}})

    def delete_with(name: str):
        return ddb.delete_item(
            TableName=table, Key=key,
            ConditionExpression="attribute_not_exists(#absent)",
            ExpressionAttributeNames={"#absent": name},
        )

    got = _refusal(lambda: delete_with("q" * 65536))
    assert got == (
        "ValidationException",
        "1 validation error detected: Attribute name is too large, must be less than 65536 bytes "
        "for key #absent",
    ), f"a 65536-character expression attribute name gave {got[0]!r} {got[1][:300]!r}"

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == {**key, "state": {"S": "open"}}, f"the refused delete changed the item: {kept!r}"

    delete_with("q" * 65535)
    gone = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in gone, f"the accepted delete left the item: {gone.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
