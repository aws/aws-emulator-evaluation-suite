"""update-item-condition-begins-with-null-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-null-operand-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with refuses a NULL substring operand and writes nothing, while a String operand
    applies, and a String operand against a stored NULL attribute only evaluates false.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "row"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "label": {"S": "alpha-one"}, "gone": {"NULL": True}, "stage": {"S": "start"}},
    )

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    def update(stage: str, path: str, operand: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #st = :st",
            ConditionExpression="begins_with(#a, :p)",
            ExpressionAttributeNames={"#st": "stage", "#a": path},
            ExpressionAttributeValues={":st": {"S": stage}, ":p": operand},
        )

    # A String prefix that matches the stored String applies the write.
    update("string-operand", "label", {"S": "alpha"})
    control = read()
    assert control["stage"] == {"S": "string-operand"}, (
        f"a matching String prefix left stage {control['stage']!r}, expected 'string-operand'"
    )

    # The same function with a NULL operand is a type error in the expression itself.
    got = _refusal(lambda: update("null-operand", "label", {"NULL": True}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        "operator or function; operator or function: begins_with, operand type: NULL",
    ), f"begins_with with a NULL operand answered {got!r}"
    after_refusal = read()
    assert after_refusal == control, (
        f"the refused update changed the item from {control!r} to {after_refusal!r}"
    )

    # A String operand against an attribute that stores NULL is legal and evaluates false.
    got = _refusal(lambda: update("null-stored", "gone", {"S": "alpha"}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with of a String prefix on a stored NULL answered {got!r}"
    )
    final = read()
    assert final == control and final["gone"] == {"NULL": True}, (
        f"a false begins_with condition changed the item from {control!r} to {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
