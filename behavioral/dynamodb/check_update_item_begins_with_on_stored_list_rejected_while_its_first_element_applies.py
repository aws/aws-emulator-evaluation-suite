"""update-item-begins-with-on-stored-list-rejected-while-its-first-element-applies."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-stored-list-rejected-while-its-first-element-applies"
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


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _code_message(fn):
    """The refused call's (code, message); an update that succeeds raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refused update, got {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """begins_with does not look inside a List: on the List path it fails UpdateItem's condition
    even when the first element starts with the prefix, which on that element's index path applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "trip", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "trip", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"trip": {"S": "loop-12"}}
    stops = {"L": [{"S": "north-gate"}, {"S": "mill-yard"}]}
    ddb.put_item(TableName=table, Item={**key, "stops": stops, "state": {"S": "planned"}})

    def mark(path: str, state: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #st = :state",
            ConditionExpression=f"begins_with({path}, :pre)",
            ExpressionAttributeNames={"#st": "state", "#r": "stops"},
            ExpressionAttributeValues={":pre": {"S": "north"}, ":state": {"S": state}},
            ReturnValues="ALL_NEW",
        )

    first = mark("#r[0]", "boarding")
    assert first["Attributes"] == {**key, "stops": stops, "state": {"S": "boarding"}}, (
        f"the prefix on the first List element did not apply: {first.get('Attributes')!r}"
    )

    got = _code_message(lambda: mark("#r", "departed"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on the List attribute answered {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "stops": stops, "state": {"S": "boarding"}}
    assert stored == expected, f"after the failed condition the item is {stored!r}, not {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
