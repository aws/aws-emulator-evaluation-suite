"""update-condition-size-of-string-set-tracks-distinct-members."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-size-of-string-set-tracks-distinct-members"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = "The conditional request failed"


def _wait_budget(ctx) -> float:
    """Seconds a table wait may take: under the runner's budget, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return 120.0
    return max(10.0, min(120.0, left - 30.0))


def _refusal(call):
    """(code, message) of the refused call; a call that goes through fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name: str, budget_s: float) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(budget_s / 2))}
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() over a String Set in an UpdateItem condition counts distinct members: an ADD of a
    member already present leaves it unchanged, and ADD and DELETE of new members move it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-sizess-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t, _wait_budget(ctx)))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 1, "MaxAttempts": int(_wait_budget(ctx))}
    )

    key = {"pk": {"S": "palette"}}
    ddb.put_item(TableName=table, Item={**key, "colours": {"SS": ["red", "green"]}, "hits": {"N": "0"}})

    def gated_bump(count: int):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD hits :one",
            ConditionExpression="size(colours) = :n",
            ExpressionAttributeValues={":one": {"N": "1"}, ":n": {"N": str(count)}},
            ReturnValues="UPDATED_NEW",
        )["Attributes"]

    # Re-adding a member already in the set does not grow it.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD colours :dup",
        ExpressionAttributeValues={":dup": {"SS": ["red"]}},
    )
    code, message = _refusal(lambda: gated_bump(3))
    assert (code, message) == ("ConditionalCheckFailedException", _FAILED), (
        f"size(colours) = 3 after re-adding 'red' answered {(code, message)!r}, "
        f"expected {('ConditionalCheckFailedException', _FAILED)!r}"
    )
    first = gated_bump(2)
    assert first == {"hits": {"N": "1"}}, f"size(colours) = 2 gated update returned {first!r}"

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD colours :more",
        ExpressionAttributeValues={":more": {"SS": ["blue", "green", "teal"]}},
    )
    second = gated_bump(4)
    assert second == {"hits": {"N": "2"}}, f"size(colours) = 4 gated update returned {second!r}"

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE colours :gone",
        ExpressionAttributeValues={":gone": {"SS": ["red", "green", "absent"]}},
    )
    third = gated_bump(2)
    assert third == {"hits": {"N": "3"}}, f"size(colours) = 2 gated update returned {third!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(item["colours"]["SS"]) == ["blue", "teal"] and item["hits"] == {"N": "3"}, (
        f"item reads back colours={item['colours']!r} hits={item['hits']!r}, "
        "expected colours {blue, teal} and hits 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
