"""update-item-add-onto-stored-string-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-onto-stored-string-attribute-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"ADD onto a String was expected to be refused but applied: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ADD whose target attribute is stored as a String is refused, with a Number or a String Set
    operand alike, and nothing in the item changes; ADD onto a stored Number still adds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-addstr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"id": {"S": "counter"}}
    original = {**key, "tally": {"N": "4"}, "code": {"S": "12"}}
    ddb.put_item(TableName=table, Item=original)

    # Positive control: the same ADD onto a stored Number applies.
    out = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD tally :n",
        ExpressionAttributeValues={":n": {"N": "3"}}, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert out == {"tally": {"N": "7"}}, f"ADD tally 3 onto 4 returned {out!r}, expected 7"

    operands = {"a Number": {"N": "3"}, "a String Set": {"SS": ["x"]}}
    for label, operand in operands.items():
        got = _refusal(lambda v=operand: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD tally :one, code :v",
            ExpressionAttributeValues={":one": {"N": "1"}, ":v": v},
        ))
        assert got == ("ValidationException", WRONG_TYPE), (
            f"ADD onto the stored String 'code' with {label} operand gave {got!r}, "
            f"expected {('ValidationException', WRONG_TYPE)!r}"
        )
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
        expected = {**key, "tally": {"N": "7"}, "code": {"S": "12"}}
        assert item == expected, (
            f"after the refused ADD with {label} operand the item is {item!r}; the sibling "
            f"ADD tally must not apply either, expected {expected!r}"
        )

    # The identical ADD applies once the attribute holds a Number.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET code = :num",
        ExpressionAttributeValues={":num": {"N": "12"}},
    )
    out = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD tally :one, code :v",
        ExpressionAttributeValues={":one": {"N": "1"}, ":v": {"N": "3"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert out == {"tally": {"N": "8"}, "code": {"N": "15"}}, (
        f"ADD onto code once it is the Number 12 returned {out!r}, expected tally 8 and code 15"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
