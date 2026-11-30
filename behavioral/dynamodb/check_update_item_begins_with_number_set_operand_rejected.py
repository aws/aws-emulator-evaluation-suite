"""update-item-begins-with-number-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-number-set-operand-rejected"
GROUP = "condition-functions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failure(fn):
    """``(code, message)`` of the refusal; an accepted call raises with its reply."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem accepted the condition and returned {reply!r}")


def _delete(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem refuses begins_with whose operand is a Number Set and writes nothing; on a Number
    Set attribute with a String prefix the condition is false, and on a String it applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bwns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"sku": {"S": "lamp-88"}}
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "code": {"S": "120-blue"},
            "sizes": {"NS": ["120", "140"]},
            "state": {"S": "draft"},
        },
    )

    def publish(path: str, prefix: dict, state: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #st = :s",
            ConditionExpression="begins_with(#p, :pre)",
            ExpressionAttributeNames={"#st": "state", "#p": path},
            ExpressionAttributeValues={":s": {"S": state}, ":pre": prefix},
        )

    set_operand = _failure(lambda: publish("code", {"NS": ["120"]}, "live"))
    assert set_operand == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        "operator or function; operator or function: begins_with, operand type: NS",
    ), f"begins_with with a Number Set operand gave {set_operand!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged["state"] == {"S": "draft"}, (
        f"the refused update still wrote state {unchanged['state']!r}"
    )

    set_attribute = _failure(lambda: publish("sizes", {"S": "120"}, "live"))
    assert set_attribute == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on a Number Set attribute with a String prefix gave {set_attribute!r}"
    )

    publish("code", {"S": "120"}, "live")
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["state"] == {"S": "live"}, (
        f"begins_with(code, '120') on '120-blue' left state {item['state']!r}"
    )
    assert sorted(item["sizes"]["NS"]) == ["120", "140"], (
        f"the Number Set read back as {item['sizes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
