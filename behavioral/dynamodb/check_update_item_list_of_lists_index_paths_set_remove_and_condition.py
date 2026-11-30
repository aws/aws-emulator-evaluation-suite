"""update-item-list-of-lists-index-paths-set-remove-and-condition."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-of-lists-index-paths-set-remove-and-condition"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"
_COND_FAILED = "The conditional request failed"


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


def _strings(*values: str) -> dict:
    return {"L": [{"S": v} for v in values]}


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Two-level list index paths in a List attribute are accepted by SET, REMOVE and a condition:
    an in-range index replaces, a past-the-end index appends, REMOVE shifts the inner list, and a
    condition on them refuses the update when the stored element or inner-list size differs.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gridpath-")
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

    key = {"pk": {"S": "board"}}
    ddb.put_item(TableName=table, Item={**key, "grid": {"L": [_strings("a", "b"), _strings("c")]}})

    out = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET grid[1][0] = :x",
        ExpressionAttributeValues={":x": {"S": "x"}}, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert out == {"grid": {"L": [_strings("x")]}}, (
        f"SET grid[1][0] returned {out!r}, expected only the touched element grid[1][0]='x'"
    )

    # An index past the end of the inner list appends there instead of padding it.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET grid[0][7] = :y",
        ExpressionAttributeValues={":y": {"S": "y"}},
    )
    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE grid[0][0]")

    before = {"L": [_strings("b", "y"), _strings("x")]}
    # The same two-level condition is evaluated against the stored item: a stale element value
    # or a stale inner-list size fails it and the SET is not applied.
    for stale_x, stale_size in (("c", "2"), ("x", "3")):
        code, message = _refusal(lambda sx=stale_x, sz=stale_size: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET grid[1][1] = :z",
            ConditionExpression="grid[1][0] = :x AND size(grid[0]) = :two",
            ExpressionAttributeValues={":x": {"S": sx}, ":z": {"S": "z"}, ":two": {"N": sz}},
        ))
        assert (code, message) == ("ConditionalCheckFailedException", _COND_FAILED), (
            f"a condition grid[1][0] = {stale_x!r} AND size(grid[0]) = {stale_size} answered "
            f"{(code, message)!r}, expected {('ConditionalCheckFailedException', _COND_FAILED)!r}"
        )
        held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["grid"]
        assert held == before, (
            f"the update refused by its condition left grid as {held!r}, expected {before!r}"
        )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET grid[1][1] = :z",
        ConditionExpression="grid[1][0] = :x AND size(grid[0]) = :two",
        ExpressionAttributeValues={":x": {"S": "x"}, ":z": {"S": "z"}, ":two": {"N": "2"}},
    )

    expected = {"L": [_strings("b", "y"), _strings("x", "z")]}
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["grid"] == expected, (
        f"after SET/REMOVE through two-level indexes grid is {item['grid']!r}, expected {expected!r}"
    )

    picked = ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True, ProjectionExpression="grid[1][1], grid[0][0]",
    )["Item"]
    want_picked = {"grid": {"L": [_strings("b"), _strings("z")]}}
    assert picked == want_picked, (
        f"projecting grid[1][1], grid[0][0] read {picked!r}, expected {want_picked!r}"
    )

    # Neighbour: a map-key step on an element that is itself a List is not a valid update path.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET grid[1].k = :v",
        ExpressionAttributeValues={":v": {"S": "v"}},
    ))
    assert (code, message) == ("ValidationException", _BAD_PATH), (
        f"SET grid[1].k on a List element answered {(code, message)!r}, "
        f"expected {('ValidationException', _BAD_PATH)!r}"
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["grid"] == expected, (
        f"the refused map-key update changed grid to {after['grid']!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
