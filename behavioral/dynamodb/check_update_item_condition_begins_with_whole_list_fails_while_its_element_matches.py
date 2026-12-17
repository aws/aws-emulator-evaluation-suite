"""update-item-condition-begins-with-whole-list-fails-while-its-element-matches."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-whole-list-fails-while-its-element-matches"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _table_gone(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _rejection(call):
    """(code, message) ``call`` is refused with; an accepted call is itself a failure."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted with {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with on a List path is false although its first element has the prefix; on the
    element's index path it holds, and on another element without the prefix it is false again.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _table_gone(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "job-3"}}
    steps = {"L": [{"S": "boot-a"}, {"S": "run"}]}
    ddb.put_item(TableName=table, Item={**key, "steps": steps, "marks": {"N": "0"}})

    def mark_if(path: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET #m = #m + :one",
            ConditionExpression=f"begins_with({path}, :pre)",
            ExpressionAttributeNames={"#m": "marks", "#s": "steps"},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": "boot"}},
            ReturnValues="UPDATED_NEW",
        )

    def marks():
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["marks"]

    got = _rejection(lambda: mark_if("#s"))
    assert got == _FAILED, f"begins_with on the whole List answered {got!r}, expected {_FAILED!r}"
    assert marks() == {"N": "0"}, f"the refused update moved marks to {marks()!r}"

    held = mark_if("#s[0]")
    assert held["Attributes"] == {"marks": {"N": "1"}}, (
        f"begins_with(steps[0], 'boot') on 'boot-a' returned {held!r}"
    )

    got = _rejection(lambda: mark_if("#s[1]"))
    assert got == _FAILED, f"begins_with(steps[1], 'boot') on 'run' answered {got!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == {**key, "steps": steps, "marks": {"N": "1"}}, (
        f"after two refused updates and one applied the item reads {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
