"""put-item-condition-begins-with-number-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-condition-begins-with-number-operand-rejected"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _refusal_of(call):
    """(code, message) of the error ``call`` raises; success raises instead of returning."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"PutItem was expected to be refused but returned {out!r}")


def _table_teardown(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutItem ConditionExpression whose begins_with operand is a Number is refused as a
    ValidationException and the stored item is kept; the same digits as a String replace it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-putbwn-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _table_teardown(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sku": {"S": "bolt-m8"}}
    original = {**key, "lot": {"S": "2207-east"}, "qty": {"N": "40"}}
    ddb.put_item(TableName=table, Item=original)

    def replace(prefix: dict, qty: str):
        return ddb.put_item(
            TableName=table,
            Item={**key, "lot": {"S": "2207-east"}, "qty": {"N": qty}},
            ConditionExpression="begins_with(lot, :lead)",
            ExpressionAttributeValues={":lead": prefix},
        )

    got = _refusal_of(lambda: replace({"N": "2207"}, "41"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: N",
    ), f"a Number begins_with operand on PutItem answered {got!r}"

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == original, f"the refused PutItem changed the item to {kept!r}, expected {original!r}"

    replace({"S": "2207"}, "42")
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    expected = {**original, "qty": {"N": "42"}}
    assert after == expected, f"the String-prefix PutItem left {after!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
