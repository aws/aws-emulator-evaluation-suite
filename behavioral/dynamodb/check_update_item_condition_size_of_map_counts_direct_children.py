"""update-item-condition-size-of-map-counts-direct-children."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-size-of-map-counts-direct-children"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_COND_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _failure(call):
    """(code, message) ``call`` is refused with; raises when the call goes through."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional update went through: {result!r}")


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() of a Map in an UpdateItem condition is its count of direct children, nested keys not
    counted, an empty Map is 0, and the count follows a key added to the stored Map.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-mapsize-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"doc": {"S": "settings"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "settings": {"M": {
            "theme": {"S": "dark"},
            "volume": {"N": "7"},
            "layout": {"M": {"left": {"N": "1"}, "right": {"N": "2"}, "top": {"N": "3"},
                             "bottom": {"N": "4"}}},
        }},
        "spare": {"M": {}},
        "stamp": {"S": "initial"},
    })

    def guarded(condition: str, size: int, stamp: str):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET stamp = :stamp",
            ConditionExpression=condition,
            ExpressionAttributeValues={":n": {"N": str(size)}, ":stamp": {"S": stamp}},
        )

    def stamp() -> str:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["stamp"]["S"]

    # Seven keys in all, three of them direct children of settings.
    got = _failure(guarded("size(settings) = :n", 7, "counted-nested"))
    assert got == _COND_FAILED, f"size(settings) = 7 answered {got!r}"
    assert stamp() == "initial", f"a failing size() condition left stamp={stamp()!r}"

    guarded("size(settings) = :n", 3, "three-children")()
    assert stamp() == "three-children", f"size(settings) = 3 left stamp={stamp()!r}"

    guarded("size(settings.layout) = :n", 4, "nested-four")()
    assert stamp() == "nested-four", f"size(settings.layout) = 4 left stamp={stamp()!r}"

    guarded("size(spare) = :n", 0, "empty-zero")()
    assert stamp() == "empty-zero", f"size(spare) = 0 left stamp={stamp()!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET settings.lang = :v",
                    ExpressionAttributeValues={":v": {"S": "en"}})
    got = _failure(guarded("size(settings) = :n", 3, "stale-count"))
    assert got == _COND_FAILED, f"size(settings) = 3 after adding a key answered {got!r}"
    assert stamp() == "empty-zero", f"a failing size() condition left stamp={stamp()!r}"

    guarded("size(settings) = :n", 4, "four-children")()
    assert stamp() == "four-children", f"size(settings) = 4 left stamp={stamp()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
