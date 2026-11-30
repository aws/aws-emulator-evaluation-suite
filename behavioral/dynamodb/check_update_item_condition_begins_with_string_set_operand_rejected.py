"""update-item-condition-begins-with-string-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-string-set-operand-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _expect_refusal(call) -> tuple[str, str]:
    """Code and message of the refusal ``call`` raises; raising also when it is accepted."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the request was accepted: {out!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A begins_with condition whose prefix is a String Set is refused by UpdateItem with
    ValidationException and leaves the item unchanged; a plain String prefix is accepted.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-bwss-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"doc": {"S": "memo-31"}}
    ddb.put_item(TableName=name, Item={**key, "path": {"S": "archive/2019/q3"},
                                       "state": {"S": "draft"}})

    got = _expect_refusal(lambda: ddb.update_item(
        TableName=name, Key=key,
        UpdateExpression="SET #st = :final",
        ConditionExpression="begins_with(#p, :prefix)",
        ExpressionAttributeNames={"#st": "state", "#p": "path"},
        ExpressionAttributeValues={":final": {"S": "filed"},
                                   ":prefix": {"SS": ["archive/", "inbox/"]}},
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: "
        "Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: SS",
    ), f"a String Set prefix operand to begins_with answered {got!r}"

    held = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert held["state"] == {"S": "draft"}, (
        f"state moved to {held['state']!r} although the update was refused"
    )

    # Neighbour: one element of that set, sent as a String, is a valid prefix the item has.
    ddb.update_item(
        TableName=name, Key=key,
        UpdateExpression="SET #st = :final",
        ConditionExpression="begins_with(#p, :prefix)",
        ExpressionAttributeNames={"#st": "state", "#p": "path"},
        ExpressionAttributeValues={":final": {"S": "filed"}, ":prefix": {"S": "archive/"}},
    )
    moved = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert moved["state"] == {"S": "filed"}, (
        f"the String prefix condition held but state is {moved['state']!r}, expected 'filed'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
