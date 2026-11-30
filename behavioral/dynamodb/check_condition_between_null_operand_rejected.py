"""condition-between-null-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-between-null-operand-rejected"
GROUP = "condition-expression-types"
SERVICES = ["dynamodb"]

_NULL_OPERAND = ("1 validation error detected: Invalid ConditionExpression: Incorrect operand "
                 "type for operator or function; operator or function: BETWEEN, operand type: NULL")


def _expect_error(send):
    """Return (code, message) from the ClientError ``send`` raises; success is a failure."""
    try:
        reply = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update was not refused: {reply!r}")


def _polls(ctx) -> int:
    """Waiter attempts at 2 s that fit the remaining budget, with a floor of 15."""
    return max(15, int(((ctx.time_left() or 300.0) - 30.0) // 2))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NULL bound in a BETWEEN condition is refused even beside a Number bound, while an attribute
    stored as NULL only fails the condition, and passes it once it holds a Number in range.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-btw-null-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "room", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "room", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _cleanup_table() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _polls(ctx)}
        )

    ctx.on_cleanup(_cleanup_table)
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _polls(ctx)}
    )

    key = {"room": {"S": "lab-3"}}
    ddb.put_item(TableName=table, Item={**key, "celsius": {"N": "21"}, "humidity": {"NULL": True}})

    def mark(condition, low):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET checked = list_append(checked, :tick)",
            ConditionExpression=condition,
            ExpressionAttributeValues={":tick": {"L": [{"S": condition}]}, ":lo": low,
                                       ":hi": {"N": "60"}},
        )

    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET checked = :none",
                    ExpressionAttributeValues={":none": {"L": []}})

    # Legal neighbour: Number bounds around a Number attribute.
    mark("celsius BETWEEN :lo AND :hi", {"N": "10"})

    got = _expect_error(lambda: mark("celsius BETWEEN :lo AND :hi", {"NULL": True}))
    assert got == ("ValidationException", _NULL_OPERAND), (
        f"a NULL lower bound answered {got!r}, expected {('ValidationException', _NULL_OPERAND)!r}"
    )

    got = _expect_error(lambda: mark("humidity BETWEEN :lo AND :hi", {"N": "10"}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"BETWEEN on a stored NULL attribute answered {got!r}, expected the condition to be false"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"L": [{"S": "celsius BETWEEN :lo AND :hi"}]}
    assert item.get("checked") == want and item.get("humidity") == {"NULL": True}, (
        f"after the refusals read checked={item.get('checked')!r} humidity={item.get('humidity')!r},"
        f" expected checked={want!r} and humidity still NULL"
    )

    # Restore: a Number in range makes the identical conditional update apply.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET humidity = :h",
                    ExpressionAttributeValues={":h": {"N": "45"}})
    mark("humidity BETWEEN :lo AND :hi", {"N": "10"})
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"L": [{"S": "celsius BETWEEN :lo AND :hi"}, {"S": "humidity BETWEEN :lo AND :hi"}]}
    assert item.get("checked") == want, (
        f"after humidity became 45, checked is {item.get('checked')!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
