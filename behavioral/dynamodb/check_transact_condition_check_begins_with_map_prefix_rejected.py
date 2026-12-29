"""transact-condition-check-begins-with-map-prefix-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-condition-check-begins-with-map-prefix-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _refused_with(call) -> tuple[str, str, object]:
    """Code, message and CancellationReasons of the error ``call`` raises; success fails."""
    try:
        reply = call()
    except ClientError as err:
        body = err.response
        return body["Error"]["Code"], body["Error"]["Message"], body.get("CancellationReasons")
    raise AssertionError(f"the transaction was expected to be refused, it returned {reply!r}")


def _delete_and_wait(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck whose begins_with prefix is a Map fails the whole call
    with ValidationException and no cancellation reasons, so its Put never lands; a String prefix
    in the same ConditionCheck commits the Put.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txbw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_and_wait(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    guard_key = {"slot": {"S": "guard-row"}}
    ddb.put_item(TableName=table, Item={**guard_key, "badge": {"S": "amber-gate-3"}})
    booked_key = {"slot": {"S": "booking-row"}}

    def book(prefix: dict, holder: str):
        return ddb.transact_write_items(TransactItems=[
            {"ConditionCheck": {
                "TableName": table,
                "Key": guard_key,
                "ConditionExpression": "begins_with(#b, :p)",
                "ExpressionAttributeNames": {"#b": "badge"},
                "ExpressionAttributeValues": {":p": prefix},
            }},
            {"Put": {
                "TableName": table,
                "Item": {**booked_key, "holder": {"S": holder}},
            }},
        ])

    code, message, reasons = _refused_with(
        lambda: book({"M": {"start": {"S": "amber"}}}, "map-prefix")
    )
    assert (code, message) == (
        "ValidationException",
        "Invalid ConditionExpression: "
        "Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: M",
    ), f"a Map prefix in a ConditionCheck answered {(code, message)!r}"
    assert reasons is None, f"a validation refusal carried CancellationReasons {reasons!r}"

    missing = ddb.get_item(TableName=table, Key=booked_key, ConsistentRead=True)
    assert "Item" not in missing, (
        f"the refused transaction still wrote its Put: {missing.get('Item')!r}"
    )

    # The legal neighbour: the same ConditionCheck with a String prefix the badge starts with.
    book({"S": "amber"}, "string-prefix")
    booked = ddb.get_item(TableName=table, Key=booked_key, ConsistentRead=True).get("Item")
    assert booked == {**booked_key, "holder": {"S": "string-prefix"}}, (
        f"the String-prefix transaction left the booking row as {booked!r}"
    )
    guard = ddb.get_item(TableName=table, Key=guard_key, ConsistentRead=True).get("Item")
    assert guard == {**guard_key, "badge": {"S": "amber-gate-3"}}, (
        f"a ConditionCheck changed the item it only reads: {guard!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
