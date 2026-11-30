"""update-item-begins-with-on-number-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-number-attribute-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; returning normally is a failure."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {res!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with never matches a Number attribute: a String prefix of its digits fails the
    condition and a Number operand is a ValidationException, while the same prefix on a String applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwnum-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _purge_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"acct": {"S": "ledger-9"}}
    seeded = {**key, "code_n": {"N": "4815"}, "code_s": {"S": "4815"}, "hits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=seeded)

    def tally(attr: str, prefix: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression="begins_with(#a, :pre)",
            ExpressionAttributeNames={"#a": attr},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": prefix},
            ReturnValues="UPDATED_NEW",
        )

    control = tally("code_s", {"S": "48"})
    assert control["Attributes"] == {"hits": {"N": "1"}}, (
        f"the prefix on the String twin did not apply: {control.get('Attributes')!r}"
    )

    got = _refusal(lambda: tally("code_n", {"S": "48"}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a String prefix against a Number attribute gave {got!r}"
    )

    got = _refusal(lambda: tally("code_n", {"N": "48"}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: N",
    ), f"a Number operand to begins_with gave {got!r}"

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**seeded, "hits": {"N": "1"}}
    assert stored == expected, f"after the refused writes the item is {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
