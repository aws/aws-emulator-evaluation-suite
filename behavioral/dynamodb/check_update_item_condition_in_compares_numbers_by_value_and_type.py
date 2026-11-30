"""update-item-condition-in-compares-numbers-by-value-and-type."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-in-compares-numbers-by-value-and-type"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

CONDITION_FAILED = "The conditional request failed"


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the conditional update was expected to fail but applied: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _marks(ddb, table: str, key: dict) -> list:
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
    return [e["S"] for e in item.get("marks", {}).get("L", [])]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition `n IN (...)` over a stored Number matches an operand equal in
    value however it is written, and never a String spelling of it or a different number.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-in-")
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

    key = {"id": {"S": "reading"}}
    ddb.put_item(TableName=table, Item={**key, "qty": {"N": "7.5"}, "marks": {"L": []}})

    def mark(label: str, condition: str, values: dict):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET marks = list_append(marks, :m)",
            ConditionExpression=condition,
            ExpressionAttributeValues={":m": {"L": [{"S": label}]}, **values},
            ReturnValues="UPDATED_NEW",
        )["Attributes"]

    out = mark("value", "qty IN (:a, :b, :c)",
               {":a": {"N": "1"}, ":b": {"N": "7.50"}, ":c": {"N": "40"}})
    assert out == {"marks": {"L": [{"S": "value"}]}}, (
        f"qty IN (1, 7.50, 40) over a stored 7.5 should apply; UPDATED_NEW {out!r}"
    )

    refused = {
        "string spelling": ("qty IN (:s)", {":s": {"S": "7.5"}}),
        "near numbers": ("qty IN (:x, :y, :z)",
                         {":x": {"N": "75"}, ":y": {"N": "0.75"}, ":z": {"N": "7.51"}}),
    }
    for label, (condition, values) in refused.items():
        got = _refusal(lambda c=condition, v=values, lb=label: mark(lb, c, v))
        assert got == ("ConditionalCheckFailedException", CONDITION_FAILED), (
            f"{condition} with the {label} operands over a stored Number 7.5 gave {got!r}, "
            f"expected {('ConditionalCheckFailedException', CONDITION_FAILED)!r}"
        )
        marks = _marks(ddb, table, key)
        assert marks == ["value"], (
            f"after the failed {label} IN the list is {marks!r}, expected ['value'] unchanged"
        )

    out = mark("negated", "NOT (qty IN (:x, :y))", {":x": {"N": "75"}, ":y": {"N": "0.75"}})
    assert out == {"marks": {"L": [{"S": "value"}, {"S": "negated"}]}}, (
        f"NOT (qty IN (75, 0.75)) over a stored 7.5 should apply; UPDATED_NEW {out!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
    assert final.get("qty") == {"N": "7.5"}, (
        f"the compared Number must be untouched; qty is {final.get('qty')!r}"
    )
    assert [e.get("S") for e in final.get("marks", {}).get("L", [])] == ["value", "negated"], (
        f"final marks are {final.get('marks')!r}, expected value then negated"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
