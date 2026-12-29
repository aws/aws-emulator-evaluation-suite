"""transact-condition-check-begins-with-binary-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-condition-check-begins-with-binary-set-operand-rejected"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _guard(fn):
    """Run ``fn`` and give back (code, message); a call that succeeds is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the transaction was expected to be refused but committed: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck whose begins_with operand is a Binary Set is refused as a
    ValidationException and its companion Put never lands; a single Binary prefix commits both.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    guard_key = {"pk": {"S": "firmware"}}
    ddb.put_item(TableName=table, Item={**guard_key, "image": {"B": b"\xca\xfe\xba\xbe"}})
    marker_key = {"pk": {"S": "rollout"}}

    def commit(prefix: dict, stage: str):
        return ddb.transact_write_items(
            TransactItems=[
                {
                    "ConditionCheck": {
                        "TableName": table,
                        "Key": guard_key,
                        "ConditionExpression": "begins_with(image, :head)",
                        "ExpressionAttributeValues": {":head": prefix},
                    }
                },
                {"Put": {"TableName": table, "Item": {**marker_key, "stage": {"S": stage}}}},
            ]
        )

    got = _guard(lambda: commit({"BS": [b"\xca\xfe"]}, "set-prefix"))
    assert got == (
        "ValidationException",
        "Invalid ConditionExpression: Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: BS",
    ), f"a Binary Set begins_with operand in a ConditionCheck answered {got!r}"

    absent = ddb.get_item(TableName=table, Key=marker_key, ConsistentRead=True)
    assert "Item" not in absent, f"the refused transaction still wrote its Put: {absent.get('Item')!r}"

    commit({"B": b"\xca\xfe"}, "byte-prefix")
    landed = ddb.get_item(TableName=table, Key=marker_key, ConsistentRead=True).get("Item")
    assert landed == {**marker_key, "stage": {"S": "byte-prefix"}}, (
        f"the Binary-prefix transaction left the marker as {landed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
