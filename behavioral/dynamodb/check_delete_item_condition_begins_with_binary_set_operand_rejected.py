"""delete-item-condition-begins-with-binary-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-condition-begins-with-binary-set-operand-rejected"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _expect_refusal(call):
    """Code and message ``call`` is refused with; returning normally fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"DeleteItem was expected to be refused but returned {result!r}")


def _drop(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteItem ConditionExpression whose begins_with operand is a Binary Set is refused as a
    ValidationException and the item survives; a single Binary prefix of the value deletes it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-delbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"doc": {"S": "scan-0031"}}
    stored = {**key, "magic": {"B": b"%PDF-1.7"}}
    ddb.put_item(TableName=table, Item=stored)

    def remove(prefix: dict):
        return ddb.delete_item(
            TableName=table,
            Key=key,
            ConditionExpression="begins_with(magic, :sig)",
            ExpressionAttributeValues={":sig": prefix},
            ReturnValues="ALL_OLD",
        )

    got = _expect_refusal(lambda: remove({"BS": [b"%PDF"]}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: BS",
    ), f"a Binary Set begins_with operand on DeleteItem answered {got!r}"

    survivor = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert survivor == stored, f"after the refused delete the item reads {survivor!r}, expected {stored!r}"

    old = remove({"B": b"%PDF"}).get("Attributes")
    assert old == stored, f"the Binary-prefix delete returned old attributes {old!r}, expected {stored!r}"
    gone = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in gone, f"the item is still readable after its delete applied: {gone.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
