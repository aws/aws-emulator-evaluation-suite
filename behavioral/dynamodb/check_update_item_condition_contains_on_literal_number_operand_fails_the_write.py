"""update-item-condition-contains-on-literal-number-operand-fails-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-literal-number-operand-fails-the-write"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FALSE = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so a failed delete raises unless its code is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _failure(call) -> tuple:
    """The (code, message) a refused ``call`` raised; a call that goes through raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update went through: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() whose first operand is a Number value is false rather than refused: a digit run,
    the equal number and a digit string all fail the write; the same digits as a String hold.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-litnum-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _gone(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"acct": {"S": "ledger-9"}}
    ddb.put_item(TableName=table, Item={**key, "tally": {"N": "0"}})

    def tick(subject: dict, needle: dict):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD tally :one",
            ConditionExpression="contains(:subject, :needle)",
            ExpressionAttributeValues={":subject": subject, ":needle": needle, ":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    def tally() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["tally"]

    for label, needle in (("a digit run", {"N": "56"}), ("the equal number", {"N": "4567"}),
                          ("a digit string", {"S": "56"})):
        got = _failure(lambda n=needle: tick({"N": "4567"}, n))
        assert got == _FALSE, f"contains on the Number 4567 with {label} answered {got!r}, expected {_FALSE!r}"
        seen = tally()
        assert seen == {"N": "0"}, f"after contains with {label} failed, tally read back as {seen!r}"

    applied = tick({"S": "4567"}, {"S": "56"})
    assert applied["Attributes"] == {"tally": {"N": "1"}}, (
        f"contains on the String '4567' with '56' returned {applied.get('Attributes')!r}, expected tally 1"
    )
    after = tally()
    assert after == {"N": "1"}, f"once the String form held, tally read back as {after!r}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
