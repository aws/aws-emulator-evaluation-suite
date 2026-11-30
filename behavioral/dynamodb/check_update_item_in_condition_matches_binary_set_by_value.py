"""update-item-in-condition-matches-binary-set-by-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-in-condition-matches-binary-set-by-value"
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


def _as_set(attr):
    """The members of a BS attribute as a set of bytes."""
    return {bytes(b) for b in attr["BS"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """IN compares a Binary Set attribute with each listed set by value, whatever the member
    order: a list holding an equal set lets the update apply; one holding only a subset fails it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-inbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table, max(30.0, min(180.0, _time_left(ctx) - 10))))
    _await_active(ddb, table, max(30.0, min(240.0, _time_left(ctx) - 60)))

    key = {"id": {"S": "digest-1"}}
    stored_members = {b"\x00\xff", b"\x10\x20\x30"}
    ddb.put_item(
        TableName=table,
        Item={**key, "hashes": {"BS": [b"\x00\xff", b"\x10\x20\x30"]}, "seen": {"N": "0"}},
    )

    # Only a subset and a disjoint set are listed: no candidate equals the stored set.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET seen = seen + :one",
        ConditionExpression="hashes IN (:disjoint, :subset)",
        ExpressionAttributeValues={
            ":disjoint": {"BS": [b"\x7f"]},
            ":subset": {"BS": [b"\x00\xff"]},
            ":one": {"N": "1"},
        },
    ))
    assert (code, message) == (
        "ConditionalCheckFailedException", "The conditional request failed"
    ), (
        f"hashes IN (disjoint, subset) answered {(code, message)!r}"
    )

    before = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert before["seen"] == {"N": "0"} and _as_set(before["hashes"]) == stored_members, (
        f"after the failed IN condition the item is {before!r}"
    )

    # The equal set is listed second, with its members in the opposite order.
    hit = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET seen = seen + :one",
        ConditionExpression="hashes IN (:disjoint, :same)",
        ExpressionAttributeValues={
            ":disjoint": {"BS": [b"\x7f"]},
            ":same": {"BS": [b"\x10\x20\x30", b"\x00\xff"]},
            ":one": {"N": "1"},
        },
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert hit == {"seen": {"N": "1"}}, f"hashes IN (disjoint, equal set) returned {hit!r}"

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["seen"] == {"N": "1"} and _as_set(after["hashes"]) == stored_members, (
        f"after the matching IN condition the item is {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
