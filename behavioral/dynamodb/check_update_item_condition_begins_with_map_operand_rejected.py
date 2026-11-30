"""update-item-condition-begins-with-map-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-map-operand-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem refuses begins_with whose prefix operand is a Map with ValidationException and
    writes nothing, while the same condition with a String prefix is evaluated and applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sku": {"S": "widget-7"}}
    ddb.put_item(TableName=table, Item={**key, "label": {"S": "crimson-lamp"},
                                        "stock": {"N": "4"}})

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #qty = :n",
        ConditionExpression="begins_with(#lbl, :pre)",
        ExpressionAttributeNames={"#qty": "stock", "#lbl": "label"},
        ExpressionAttributeValues={":n": {"N": "9"}, ":pre": {"M": {"head": {"S": "crimson"}}}},
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: "
        "Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: M",
    ), f"a Map prefix operand to begins_with answered {(code, message)!r}"

    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal["stock"] == {"N": "4"}, (
        f"the refused update still changed stock: {after_refusal['stock']!r}, expected N 4"
    )

    # The legal neighbour: the same function and path with a String prefix the item matches.
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #qty = :n",
        ConditionExpression="begins_with(#lbl, :pre)",
        ExpressionAttributeNames={"#qty": "stock", "#lbl": "label"},
        ExpressionAttributeValues={":n": {"N": "9"}, ":pre": {"S": "crimson"}},
    )
    applied = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert applied["stock"] == {"N": "9"}, (
        f"a String prefix that matches did not apply the update: stock is {applied['stock']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
