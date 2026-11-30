"""update-item-begins-with-bool-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-bool-operand-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_OPERAND_TYPE_MSG = (
    "1 validation error detected: "
    "Invalid ConditionExpression: Incorrect operand type for operator or function; "
    "operator or function: begins_with, operand type: BOOL"
)


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _code_and_message(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """UpdateItem refuses a begins_with whose prefix operand is a Boolean as a malformed condition,
    while a String prefix is evaluated: false against a stored Boolean, true against a String.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwbool-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"sku": {"S": "widget-9"}}
    stored = {**key, "label": {"S": "true-blue"}, "active": {"BOOL": True}}
    ddb.put_item(TableName=table, Item=stored)

    def tag_if_prefixed(attr, prefix):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET tagged = :t",
            ConditionExpression="begins_with(#a, :p)",
            ExpressionAttributeNames={"#a": attr},
            ExpressionAttributeValues={":p": prefix, ":t": {"S": attr}},
        )

    got = _code_and_message(lambda: tag_if_prefixed("label", {"BOOL": True}))
    assert got == ("ValidationException", _OPERAND_TYPE_MSG), (
        f"begins_with with a Boolean prefix operand answered {got!r}"
    )

    on_bool = _code_and_message(lambda: tag_if_prefixed("active", {"S": "tr"}))
    assert on_bool == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with of a String prefix against a stored Boolean answered {on_bool!r}"
    )
    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert untouched == stored, f"after both refusals the item read back as {untouched!r}"

    tag_if_prefixed("label", {"S": "true"})
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final == {**stored, "tagged": {"S": "label"}}, (
        f"after the String-prefix update held the item read back as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
