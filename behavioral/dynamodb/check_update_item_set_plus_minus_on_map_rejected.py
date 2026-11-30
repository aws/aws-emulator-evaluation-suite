"""update-item-set-plus-minus-on-map-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-plus-minus-on-map-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_STORED_WRONG_TYPE = "An operand in the update expression has an incorrect data type"
_MAP_VALUE_MINUS = (
    "1 validation error detected: Invalid UpdateExpression: "
    "Incorrect operand type for operator or function; "
    "operator or function: -, operand type: M"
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
    """SET arithmetic refuses a Map operand, whether the stored attribute or the supplied value
    is the Map, and writes nothing; the same + and - on Number operands apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-mapmath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table, max(30.0, min(180.0, _time_left(ctx) - 10))))
    _await_active(ddb, table, max(30.0, min(240.0, _time_left(ctx) - 60)))

    key = {"id": {"S": "meter-1"}}
    original = {
        **key,
        "limits": {"M": {"soft": {"N": "2"}, "hard": {"N": "8"}}},
        "used": {"N": "4"},
    }
    ddb.put_item(TableName=table, Item=original)

    # The stored attribute is a Map and the value a Number: refused when the item is read.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET limits = limits + :step",
        ExpressionAttributeValues={":step": {"N": "1"}},
    ))
    assert (code, message) == ("ValidationException", _STORED_WRONG_TYPE), (
        f"SET limits = limits + 1 with limits a Map answered {(code, message)!r}, "
        f"expected ('ValidationException', {_STORED_WRONG_TYPE!r})"
    )

    # The supplied value is a Map and the stored attribute a Number.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET used = used - :chunk",
        ExpressionAttributeValues={":chunk": {"M": {"n": {"N": "1"}}}},
    ))
    assert (code, message) == ("ValidationException", _MAP_VALUE_MINUS), (
        f"SET used = used - <Map value> answered {(code, message)!r}, "
        f"expected ('ValidationException', {_MAP_VALUE_MINUS!r})"
    )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert untouched == original, (
        f"after both refused updates the item is {untouched!r}, expected {original!r}"
    )

    # Legal neighbours: the same + and - forms on Number operands, one a leaf inside the Map.
    applied = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET used = used - :step, limits.hard = limits.hard + :step",
        ExpressionAttributeValues={":step": {"N": "1"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert applied == {"used": {"N": "3"}, "limits": {"M": {"hard": {"N": "9"}}}}, (
        f"SET used = used - 1, limits.hard = limits.hard + 1 returned {applied!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {
        **key,
        "limits": {"M": {"soft": {"N": "2"}, "hard": {"N": "9"}}},
        "used": {"N": "3"},
    }
    assert final == expected, f"the stored item after the accepted update is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
