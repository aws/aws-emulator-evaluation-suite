"""update-item-attribute-not-exists-accepts-stored-string-operand."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-accepts-stored-string-operand"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _raised(call) -> ClientError:
    """The ClientError from ``call``; an accepted call fails the check, naming its answer."""
    try:
        answer = call()
    except ClientError as err:
        return err
    raise AssertionError(f"expected the condition to stop the write, got {answer!r}")


def _drop(ddb, table: str) -> None:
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
    """attribute_not_exists on a path holding a String is accepted by UpdateItem: an empty
    string counts as present and blocks the write, and an item without the attribute is written.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-anes-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "handle", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "handle", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    blank = {"handle": {"S": "otter"}, "nickname": {"S": ""}, "level": {"N": "3"}}
    bare = {"handle": {"S": "heron"}, "level": {"N": "5"}}
    ddb.put_item(TableName=table, Item=blank)
    ddb.put_item(TableName=table, Item=bare)

    def set_nickname(handle: str):
        return ddb.update_item(
            TableName=table, Key={"handle": {"S": handle}},
            UpdateExpression="SET #nick = :nick ADD #lvl :bump",
            ConditionExpression="attribute_not_exists(#nick)",
            ExpressionAttributeNames={"#nick": "nickname", "#lvl": "level"},
            ExpressionAttributeValues={":nick": {"S": "swift"}, ":bump": {"N": "1"}},
        )

    err = _raised(lambda: set_nickname("otter"))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a stored empty String answered {got!r}"
    )
    unchanged = ddb.get_item(TableName=table, Key={"handle": blank["handle"]},
                             ConsistentRead=True)["Item"]
    assert unchanged == blank, (
        f"neither attribute may change when the condition fails, the item reads {unchanged!r}"
    )

    # The neighbour: the same expression on an item with no nickname attribute is applied.
    set_nickname("heron")
    written = ddb.get_item(TableName=table, Key={"handle": bare["handle"]},
                           ConsistentRead=True)["Item"]
    expected = {"handle": {"S": "heron"}, "nickname": {"S": "swift"}, "level": {"N": "6"}}
    assert written == expected, f"the accepted update left {written!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
