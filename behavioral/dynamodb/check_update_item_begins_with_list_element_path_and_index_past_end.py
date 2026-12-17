"""update-item-begins-with-list-element-path-and-index-past-end."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-list-element-path-and-index-past-end"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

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
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _refused(fn):
    """The (code, message) a refused call carries; a call that goes through raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with on a list element path reads that element: a prefix of element [1] applies the
    update, the same prefix at [0] or at an index past the list's end fails the condition.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.Attributes.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "route-4"}}
    stops = {"L": [{"S": "harbor-east"}, {"S": "mill-lane"}, {"S": "quarry"}]}
    ddb.put_item(TableName=table, Item={**key, "stops": stops, "passes": {"N": "0"}})

    def pass_if(index: int):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #c :one",
            ConditionExpression=f"begins_with(#st[{index}], :pre)",
            ExpressionAttributeNames={"#c": "passes", "#st": "stops"},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": "mill"}},
            ReturnValues="UPDATED_NEW",
        )

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    applied = pass_if(1)
    assert applied.get("Attributes") == {"passes": {"N": "1"}}, (
        f"begins_with(stops[1], 'mill') on 'mill-lane' returned {applied.get('Attributes')!r}"
    )

    failed = "ConditionalCheckFailedException", "The conditional request failed"
    for index in (0, 7):
        got = _refused(lambda i=index: pass_if(i))
        assert got == failed, f"begins_with(stops[{index}], 'mill') answered {got!r}, expected {failed!r}"

    item = stored()
    assert item["passes"] == {"N": "1"}, f"passes reads {item['passes']!r}; only the [1] update should apply"
    assert item["stops"] == stops, f"the list changed to {item['stops']!r}, expected {stops!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
