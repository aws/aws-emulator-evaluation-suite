"""update-item-set-plus-minus-between-number-paths-reads-pre-update-values."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-plus-minus-between-number-paths-reads-pre-update-values"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but it applied: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _stored(ddb, table: str, key: dict) -> dict:
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SET with + and - between two stored Number paths computes exact decimals from the values
    as they were before the update, for every action at once; the same + over a stored String
    is refused and leaves the item as it was.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-arith-")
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

    key = {"id": {"S": "ledger"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "left": {"N": "10.25"},
        "right": {"N": "3.5"},
        "label": {"S": "ten"},
    })

    # Both actions read the pre-update values: left - right and left + right, not a running total.
    out = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #l = #l - #r, #r = #l + #r",
        ExpressionAttributeNames={"#l": "left", "#r": "right"},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert out == {"left": {"N": "6.75"}, "right": {"N": "13.75"}}, (
        f"UPDATED_NEW after SET left = left - right, right = left + right was {out!r}, "
        "expected left 6.75 and right 13.75"
    )

    after = _stored(ddb, table, key)
    assert after.get("left") == {"N": "6.75"} and after.get("right") == {"N": "13.75"}, (
        f"a consistent read after the arithmetic holds left={after.get('left')!r} "
        f"right={after.get('right')!r}, expected 6.75 and 13.75"
    )

    # Subtraction below zero stays exact and signed.
    out = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #d = #l - #r",
        ExpressionAttributeNames={"#d": "delta", "#l": "left", "#r": "right"},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert out == {"delta": {"N": "-7"}}, (
        f"SET delta = left - right (6.75 - 13.75) returned {out!r}, expected delta -7"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #l = #l + #s",
        ExpressionAttributeNames={"#l": "left", "#s": "label"},
    ))
    assert got == ("ValidationException", WRONG_TYPE), (
        f"SET left = left + label, label a String, gave {got!r}, "
        f"expected {('ValidationException', WRONG_TYPE)!r}"
    )

    final = _stored(ddb, table, key)
    expected = {
        **key,
        "left": {"N": "6.75"},
        "right": {"N": "13.75"},
        "delta": {"N": "-7"},
        "label": {"S": "ten"},
    }
    assert final == expected, (
        f"after the refused String arithmetic the item is {final!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
