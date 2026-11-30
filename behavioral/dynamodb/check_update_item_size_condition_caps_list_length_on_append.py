"""update-item-size-condition-caps-list-length-on-append."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-size-condition-caps-list-length-on-append"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop_table(ddb, name, budget_s):
    """Delete ``name`` and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    attempts = max(5, int(budget_s // 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _await_active(ddb, name, budget_s):
    """Poll DescribeTable until ``name`` reports ACTIVE, raising once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """size() on a List attribute counts its elements, so a size(...) < :cap condition lets
    list_append grow the list to the cap and refuses the append past it, leaving the list as is.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-sizecap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table, max(30.0, min(180.0, _time_left(ctx) - 10))))
    _await_active(ddb, table, max(30.0, min(240.0, _time_left(ctx) - 60)))

    key = {"id": {"S": "queue-1"}}
    # A long string element: size() of a list counts elements, never the bytes inside them.
    seed = [{"S": "x" * 40}, {"N": "7"}]
    ddb.put_item(TableName=table, Item={**key, "slots": {"L": seed}})

    values = {":more": {"L": [{"S": "late"}]}, ":cap": {"N": "3"}}
    grown = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET slots = list_append(slots, :more)",
        ConditionExpression="size(slots) < :cap",
        ExpressionAttributeValues=values,
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    expected = seed + [{"S": "late"}]
    assert grown == {"slots": {"L": expected}}, (
        f"append under size(slots) < 3 with two elements returned {grown!r}, expected {expected!r}"
    )

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET slots = list_append(slots, :more)",
        ConditionExpression="size(slots) < :cap",
        ExpressionAttributeValues=values,
    ))
    assert (code, message) == (
        "ConditionalCheckFailedException", "The conditional request failed"
    ), (
        f"append with three elements under size(slots) < 3 answered {(code, message)!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["slots"] == {"L": expected}, (
        f"after the refused append the list is {stored['slots']!r}, expected {expected!r}"
    )

    # The exact element count also satisfies an equality, which here gates a REMOVE.
    trimmed = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="REMOVE slots[0]",
        ConditionExpression="size(slots) = :cap",
        ExpressionAttributeValues={":cap": {"N": "3"}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert trimmed["slots"] == {"L": expected[1:]}, (
        f"REMOVE slots[0] under size(slots) = 3 left {trimmed['slots']!r}, "
        f"expected {expected[1:]!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "slots": {"L": expected[1:]}}, (
        f"the stored item after the trim is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
