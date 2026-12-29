"""update-item-contains-on-list-of-lists-matches-whole-inner-list."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-contains-on-list-of-lists-matches-whole-inner-list"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_UNMET = ("ConditionalCheckFailedException", "The conditional request failed")


def _cleanup(undo, *missing_codes: str):
    """Run ``undo`` at teardown; a code outside ``missing_codes`` propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refused_with(call):
    """The ``(code, message)`` a refused ``call`` raises; a call that goes through raises."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the condition to fail, but the update applied: {resp!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() on a List of Lists matches an inner list only as a whole, equal element for element
    in order; a prefix, a reordering or a scalar inside an inner list does not match, but the same
    scalar matches once the path indexes that inner list.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-lol-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    pair = [{"S": "north"}, {"S": "east"}]
    grid = {"L": [{"L": pair}, {"L": [{"S": "south"}]}]}
    key = {"id": {"S": "grid-1"}}
    ddb.put_item(TableName=table, Item={**key, "grid": grid})

    def guarded(path: str, operand: dict, mark: str):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #m = :mark",
            ConditionExpression=f"contains({path}, :needle)",
            ExpressionAttributeNames={"#g": "grid", "#m": "mark"},
            ExpressionAttributeValues={":needle": operand, ":mark": {"S": mark}},
        )

    def mark_now():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        assert item["grid"] == grid, f"a conditional SET changed the tested list to {item['grid']!r}"
        return item.get("mark")

    misses = (
        ("a prefix of the inner list", {"L": pair[:1]}),
        ("the inner list reordered", {"L": list(reversed(pair))}),
        ("a scalar inside an inner list", {"S": "north"}),
    )
    for label, operand in misses:
        got = _refused_with(guarded("#g", operand, label))
        assert got == _UNMET, f"contains(grid, {label}): expected {_UNMET!r}, got {got!r}"
    assert mark_now() is None, "a contains() that failed still wrote the mark attribute"

    guarded("#g", {"L": pair}, "whole-inner-list")()
    assert mark_now() == {"S": "whole-inner-list"}, (
        "contains(grid, inner list) did not apply although grid holds that list as an element"
    )

    guarded("#g[0]", {"S": "north"}, "indexed-inner-list")()
    assert mark_now() == {"S": "indexed-inner-list"}, (
        "contains(grid[0], 'north') did not apply although grid[0] holds 'north'"
    )

    got = _refused_with(guarded("#g[1]", {"S": "north"}, "wrong-inner-list"))
    assert got == _UNMET, f"contains(grid[1], 'north'): expected {_UNMET!r}, got {got!r}"
    assert mark_now() == {"S": "indexed-inner-list"}, "a failed contains() on grid[1] moved the mark"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
