"""update-item-condition-begins-with-list-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-list-operand-rejected"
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
    """begins_with refuses a List operand even when the path names a stored list, and writes
    nothing; a String operand on that list's first element is accepted and applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"k": {"S": "steps"}}
    steps = {"L": [{"S": "checkout-cart"}, {"S": "pay"}]}
    ddb.put_item(TableName=table, Item={**key, "steps": steps})

    def mark(path: str, operand: dict, note: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #note = :note",
            ConditionExpression=f"begins_with({path}, :pre)",
            ExpressionAttributeNames={"#s": "steps", "#note": "note"},
            ExpressionAttributeValues={":pre": operand, ":note": {"S": note}},
        )

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    got = _refusal(lambda: mark("#s", {"L": [{"S": "checkout-cart"}]}, "list-prefix"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        "operator or function; operator or function: begins_with, operand type: L",
    ), f"begins_with with a List operand answered {got!r}"
    untouched = read()
    assert untouched == {**key, "steps": steps}, (
        f"the refused update changed the item to {untouched!r}"
    )

    # The legal neighbour: a String prefix of the list's first element, addressed by index.
    mark("#s[0]", {"S": "checkout"}, "element-prefix")
    applied = read()
    assert applied == {**key, "steps": steps, "note": {"S": "element-prefix"}}, (
        f"a matching prefix on steps[0] left the item as {applied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
