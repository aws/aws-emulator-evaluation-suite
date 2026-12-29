"""transact-write-condition-check-begins-with-string-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-condition-check-begins-with-string-set-operand-rejected"
GROUP = "transaction-conditions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that returns fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the transaction was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck whose begins_with prefix is a String Set is refused as
    invalid and the Put beside it is not written; a String prefix commits both.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txbwss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    guard = {"slot": {"S": "route-a"}}
    booked = {"slot": {"S": "booking-a"}}
    ddb.put_item(TableName=table, Item={**guard, "region": {"S": "west-coast"}})

    def book(prefix: dict):
        return ddb.transact_write_items(TransactItems=[
            {"ConditionCheck": {
                "TableName": table, "Key": guard,
                "ConditionExpression": "begins_with(#r, :pre)",
                "ExpressionAttributeNames": {"#r": "region"},
                "ExpressionAttributeValues": {":pre": prefix},
            }},
            {"Put": {"TableName": table, "Item": {**booked, "seat": {"N": "12"}}}},
        ])

    got = _refused(lambda: book({"SS": ["west", "east"]}))
    assert got == (
        "ValidationException",
        "Invalid ConditionExpression: Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: SS",
    ), f"a String Set begins_with prefix in a ConditionCheck answered {got!r}"
    absent = ddb.get_item(TableName=table, Key=booked, ConsistentRead=True)
    assert "Item" not in absent, f"the refused transaction wrote its Put: {absent.get('Item')!r}"

    book({"S": "west"})
    written = ddb.get_item(TableName=table, Key=booked, ConsistentRead=True).get("Item")
    assert written == {**booked, "seat": {"N": "12"}}, (
        f"a String prefix ConditionCheck committed but the Put reads {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
