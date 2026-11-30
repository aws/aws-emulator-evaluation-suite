"""update-item-attribute-not-exists-accepts-stored-number-operand."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-accepts-stored-number-operand"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _failed_condition(call) -> ClientError:
    """The ClientError ``call`` raises; a call that goes through fails the check."""
    try:
        reply = call()
    except ClientError as err:
        return err
    raise AssertionError(f"the conditional update was expected to fail but returned {reply!r}")


def _delete_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem accepts attribute_not_exists on a path holding a Number: a stored zero still
    exists, so the condition fails with the old item returned, and an item lacking it is updated.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-anen-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "job", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "job", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    counted = {"job": {"S": "nightly-export"}, "attempts": {"N": "0"}}
    fresh = {"job": {"S": "weekly-rollup"}}
    ddb.put_item(TableName=table, Item=counted)
    ddb.put_item(TableName=table, Item=fresh)

    def claim(job: str):
        return ddb.update_item(
            TableName=table, Key={"job": {"S": job}},
            UpdateExpression="SET #a = :first",
            ConditionExpression="attribute_not_exists(#a)",
            ExpressionAttributeNames={"#a": "attempts"},
            ExpressionAttributeValues={":first": {"N": "1"}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
            ReturnValues="ALL_NEW",
        )

    err = _failed_condition(lambda: claim("nightly-export"))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a stored Number 0 answered {got!r}"
    )
    assert err.response.get("Item") == counted, (
        f"the failed condition returned old item {err.response.get('Item')!r}, expected {counted!r}"
    )
    kept = ddb.get_item(TableName=table, Key={"job": counted["job"]}, ConsistentRead=True)["Item"]
    assert kept == counted, f"the item changed to {kept!r} although its condition failed"

    # The neighbour: the identical request against an item without the attribute succeeds.
    out = claim("weekly-rollup")
    assert out["Attributes"] == {**fresh, "attempts": {"N": "1"}}, (
        f"the update on an item lacking the attribute returned {out['Attributes']!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"job": fresh["job"]}, ConsistentRead=True)["Item"]
    assert stored == {**fresh, "attempts": {"N": "1"}}, (
        f"after the accepted update the item reads {stored!r}, expected attempts N 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
