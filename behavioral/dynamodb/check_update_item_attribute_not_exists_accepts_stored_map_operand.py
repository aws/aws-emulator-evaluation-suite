"""update-item-attribute-not-exists-accepts-stored-map-operand."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-accepts-stored-map-operand"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _condition_error(call) -> tuple[str, str]:
    """Code and message ``call`` is refused with; raises when the call is accepted instead."""
    try:
        result = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the write was expected to be blocked by its condition: {result!r}")


def _teardown_table(ddb, table: str) -> None:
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
    """UpdateItem accepts attribute_not_exists on a Map: an empty stored map exists and blocks
    the write, a key absent inside it satisfies the condition, and an item lacking it is written.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-anem-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _teardown_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    with_map = {"acct": {"S": "cobalt"}, "settings": {"M": {}}}
    without = {"acct": {"S": "amber"}}
    ddb.put_item(TableName=table, Item=with_map)
    ddb.put_item(TableName=table, Item=without)

    whole = {
        "UpdateExpression": "SET #cfg = :cfg",
        "ConditionExpression": "attribute_not_exists(#cfg)",
        "ExpressionAttributeNames": {"#cfg": "settings"},
        "ExpressionAttributeValues": {":cfg": {"M": {"tz": {"S": "UTC"}}}},
    }
    got = _condition_error(lambda: ddb.update_item(
        TableName=table, Key={"acct": with_map["acct"]}, **whole))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a stored empty Map answered {got!r}"
    )
    held = ddb.get_item(TableName=table, Key={"acct": with_map["acct"]}, ConsistentRead=True)["Item"]
    assert held == with_map, f"the blocked update rewrote the item to {held!r}"

    # A key missing inside the existing map does not exist, so the nested condition holds.
    ddb.update_item(
        TableName=table, Key={"acct": with_map["acct"]},
        UpdateExpression="SET #cfg.#tz = :tz",
        ConditionExpression="attribute_not_exists(#cfg.#tz)",
        ExpressionAttributeNames={"#cfg": "settings", "#tz": "tz"},
        ExpressionAttributeValues={":tz": {"S": "UTC"}},
    )
    nested = ddb.get_item(TableName=table, Key={"acct": with_map["acct"]}, ConsistentRead=True)["Item"]
    assert nested["settings"] == {"M": {"tz": {"S": "UTC"}}}, (
        f"the nested attribute_not_exists update left settings {nested['settings']!r}"
    )

    # The neighbour: the whole-map request on an item with no settings attribute is applied.
    ddb.update_item(TableName=table, Key={"acct": without["acct"]}, **whole)
    created = ddb.get_item(TableName=table, Key={"acct": without["acct"]}, ConsistentRead=True)["Item"]
    assert created == {"acct": {"S": "amber"}, "settings": {"M": {"tz": {"S": "UTC"}}}}, (
        f"the accepted update on an item lacking settings left {created!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
