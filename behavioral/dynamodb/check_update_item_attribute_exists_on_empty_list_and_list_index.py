"""update-item-attribute-exists-on-empty-list-and-list-index."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-on-empty-list-and-list-index"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _code_and_message(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """attribute_exists is true for an empty List, so a guarded list_append applies; on a list
    element path it is true for an index that holds a value and false one past the end.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-lexist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "queue", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "queue", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"queue": {"S": "inbox"}}
    ddb.put_item(TableName=table, Item={**key, "jobs": {"L": []}})

    appended = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET #j = list_append(#j, :more)",
        ConditionExpression="attribute_exists(#j)",
        ExpressionAttributeNames={"#j": "jobs"},
        ExpressionAttributeValues={":more": {"L": [{"S": "job-1"}]}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert appended == {"jobs": {"L": [{"S": "job-1"}]}}, (
        f"guarded list_append on an empty List returned {appended!r}"
    )

    def mark(index: int):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET marked = :m",
            ConditionExpression=f"attribute_exists(#j[{index}])",
            ExpressionAttributeNames={"#j": "jobs"},
            ExpressionAttributeValues={":m": {"N": str(index)}},
        )

    past_end = _code_and_message(lambda: mark(1))
    assert past_end == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on the index past the list's end answered {past_end!r}"
    )
    unmarked = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert unmarked == {**key, "jobs": {"L": [{"S": "job-1"}]}}, (
        f"after the refused index guard the item read back as {unmarked!r}"
    )

    mark(0)
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final == {**key, "jobs": {"L": [{"S": "job-1"}]}, "marked": {"N": "0"}}, (
        f"after the index-0 guard held the item read back as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
