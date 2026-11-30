"""update-item-attribute-exists-number-set-until-last-element-deleted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-number-set-until-last-element-deleted"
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


def _table_gone(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _failed_condition(fn):
    """Code and message for a write whose condition was false; a successful write raises."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write succeeded although its condition should be false: {resp!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists is true for a Number Set attribute; deleting its last element removes the
    attribute, after which attribute_exists refuses the write and attribute_not_exists allows it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-exns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _table_gone(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"k": {"S": "sensor-4"}}
    ddb.put_item(TableName=table, Item={**key, "readings": {"NS": ["3", "11"]}, "rev": {"N": "0"}})
    names = {"#r": "readings"}

    def guarded(condition: str, update: str, values: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression=update,
            ConditionExpression=condition,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW",
        )

    one = {":one": {"N": "1"}}
    first = guarded("attribute_exists(#r)", "SET rev = rev + :one", one)["Attributes"]
    assert first["rev"] == {"N": "1"}, f"attribute_exists on a Number Set did not apply: {first!r}"
    assert sorted(first["readings"]["NS"], key=int) == ["3", "11"], f"the set changed: {first!r}"

    emptied = guarded(
        "attribute_exists(#r)",
        "DELETE #r :both SET rev = rev + :one",
        {":both": {"NS": ["11", "3"]}, **one},
    )["Attributes"]
    assert "readings" not in emptied, f"deleting every element left the attribute: {emptied!r}"
    assert emptied["rev"] == {"N": "2"}, f"the emptying update did not apply: {emptied!r}"

    refused = _failed_condition(lambda: guarded("attribute_exists(#r)", "SET rev = rev + :one", one))
    assert refused == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on the removed Number Set gave {refused!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**key, "rev": {"N": "2"}}, f"after the refused write the item is {stored!r}"

    regrown = guarded(
        "attribute_not_exists(#r)", "ADD #r :seed SET rev = rev + :one", {":seed": {"NS": ["7"]}, **one}
    )["Attributes"]
    assert regrown == {**key, "readings": {"NS": ["7"]}, "rev": {"N": "3"}}, (
        f"attribute_not_exists on the removed set did not apply: {regrown!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
