"""update-item-contains-on-stored-number-rejected-while-string-twin-applies."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-contains-on-stored-number-rejected-while-string-twin-applies"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_and_wait(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _failure(fn):
    """The (code, message) ``fn`` fails with; success is itself a failed assertion."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was applied but should have been refused: {resp!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """contains() on a Number attribute is false for its own digits, as a String or a Number
    operand, so UpdateItem fails its condition; the same digits on a String twin apply the update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ctnum-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "badge", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "badge", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _delete_and_wait(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"badge": {"S": "guest-3"}}
    seeded = {**key, "pin_num": {"N": "27183"}, "pin_text": {"S": "27183"}, "door": {"S": "shut"}}
    ddb.put_item(TableName=table, Item=seeded)

    def open_with(attr: str, operand: dict, door: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET door = :d",
            ConditionExpression="contains(#p, :sub)",
            ExpressionAttributeNames={"#p": attr},
            ExpressionAttributeValues={":sub": operand, ":d": {"S": door}},
            ReturnValues="UPDATED_NEW",
        )

    twin = open_with("pin_text", {"S": "718"}, "ajar")
    assert twin["Attributes"] == {"door": {"S": "ajar"}}, (
        f"contains of a substring on the String twin did not apply: {twin.get('Attributes')!r}"
    )

    as_text = _failure(lambda: open_with("pin_num", {"S": "718"}, "open"))
    assert as_text == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains of String digits on the Number attribute answered {as_text!r}"
    )

    as_number = _failure(lambda: open_with("pin_num", {"N": "27183"}, "open"))
    assert as_number == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains of the Number's own value on the Number attribute answered {as_number!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**seeded, "door": {"S": "ajar"}}
    assert stored == expected, f"the item reads {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
