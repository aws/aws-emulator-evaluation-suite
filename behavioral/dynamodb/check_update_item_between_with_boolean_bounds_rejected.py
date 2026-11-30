"""update-item-between-with-boolean-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-between-with-boolean-bounds-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_BOOL_OPERAND = (
    "1 validation error detected: Invalid ConditionExpression: "
    "Incorrect operand type for operator or function; "
    "operator or function: BETWEEN, operand type: BOOL"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop_table(ddb, name, budget_s):
    """Delete ``name`` and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    attempts = max(5, int(budget_s // 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _await_active(ddb, name, budget_s):
    """Poll DescribeTable until ``name`` reports ACTIVE, raising once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A BETWEEN whose bounds are Booleans is refused as a ValidationException before any write,
    while BETWEEN over Number bounds and Boolean equality on the same item both apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-btwbool-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table, max(30.0, min(180.0, _time_left(ctx) - 10))))
    _await_active(ddb, table, max(30.0, min(240.0, _time_left(ctx) - 60)))

    key = {"id": {"S": "switch-1"}}
    original = {**key, "enabled": {"BOOL": True}, "level": {"N": "5"}}
    ddb.put_item(TableName=table, Item=original)

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET marked = :mark",
        ConditionExpression="enabled BETWEEN :lo AND :hi",
        ExpressionAttributeValues={
            ":lo": {"BOOL": False}, ":hi": {"BOOL": True}, ":mark": {"S": "bool-range"},
        },
    ))
    assert (code, message) == ("ValidationException", _BOOL_OPERAND), (
        f"enabled BETWEEN false AND true answered {(code, message)!r}, "
        f"expected ('ValidationException', {_BOOL_OPERAND!r})"
    )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert untouched == original, (
        f"after the refused BETWEEN the item is {untouched!r}, expected {original!r}"
    )

    # Legal neighbour: the same BETWEEN form over Number bounds on the Number attribute.
    ranged = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET marked = :mark",
        ConditionExpression="#lvl BETWEEN :lo AND :hi",
        ExpressionAttributeNames={"#lvl": "level"},
        ExpressionAttributeValues={
            ":lo": {"N": "1"}, ":hi": {"N": "9"}, ":mark": {"S": "number-range"},
        },
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert ranged == {"marked": {"S": "number-range"}}, (
        f"level BETWEEN 1 AND 9 with level 5 returned {ranged!r}"
    )

    # A Boolean is compared with = against a Boolean value.
    flagged = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET marked = :mark",
        ConditionExpression="enabled = :on",
        ExpressionAttributeValues={":on": {"BOOL": True}, ":mark": {"S": "bool-equal"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert flagged == {"marked": {"S": "bool-equal"}}, (
        f"enabled = true with enabled true returned {flagged!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**original, "marked": {"S": "bool-equal"}}, (
        f"the stored item after both accepted updates is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
