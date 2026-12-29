"""put-item-condition-begins-with-list-prefix-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-condition-begins-with-list-prefix-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _code_message(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; a call that succeeds fails."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"PutItem was expected to be refused but returned {reply!r}")


def _drop(ddb, table: str) -> None:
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
    """PutItem refuses a ConditionExpression whose begins_with prefix is a List with
    ValidationException and keeps the stored item, while a String prefix replaces it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ConditionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-putbw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"code": {"S": "parcel-512"}}
    original = {**key, "route": {"S": "north-dock-7"}, "rev": {"N": "1"}}
    ddb.put_item(TableName=table, Item=original)
    replacement = {**key, "route": {"S": "north-dock-9"}, "rev": {"N": "2"}}

    def replace(prefix: dict):
        return ddb.put_item(
            TableName=table,
            Item=replacement,
            ConditionExpression="begins_with(#r, :p)",
            ExpressionAttributeNames={"#r": "route"},
            ExpressionAttributeValues={":p": prefix},
        )

    got = _code_message(lambda: replace({"L": [{"S": "north"}]}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: "
        "Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: L",
    ), f"a List prefix in a PutItem condition answered {got!r}"
    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == original, f"the refused PutItem changed the item to {kept!r}"

    # The legal neighbour: a String prefix the stored route starts with lets the put replace it.
    replace({"S": "north"})
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert stored == replacement, f"the String-prefix PutItem left the item as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
