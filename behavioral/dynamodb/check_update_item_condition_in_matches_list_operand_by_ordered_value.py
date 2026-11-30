"""update-item-condition-in-matches-list-operand-by-ordered-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-in-matches-list-operand-by-ordered-value"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_UNMET = "The conditional request failed"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_table(ddb, name, budget_s):
    """Delete the table and poll until DescribeTable answers not-found."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table still present {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _await_active(ddb, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table status {status!r} after {budget_s:.0f}s, expected ACTIVE")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition 'attr IN (...)' accepts List operands and matches a stored List only by
    equal elements in equal order; a reordered or shorter List fails the condition.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-inlst-")
    wait_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name, wait_s))
    _await_active(ddb, table, wait_s)

    key = {"pk": {"S": "route"}}
    stops = {"L": [{"S": "north"}, {"N": "2"}]}
    original = {**key, "stops": stops, "hits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=original)

    def bump(values):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET hits = hits + :one",
            ConditionExpression="stops IN (" + ", ".join(sorted(values)) + ")",
            ExpressionAttributeValues={":one": {"N": "1"}, **values},
            ReturnValues="UPDATED_NEW",
        )

    reordered = {"L": [{"N": "2"}, {"S": "north"}]}
    shorter = {"L": [{"S": "north"}]}
    retyped = {"L": [{"S": "north"}, {"S": "2"}]}
    got = _refusal(lambda: bump({":a": reordered, ":b": shorter, ":c": retyped}))
    assert got == ("ConditionalCheckFailedException", _UNMET), (
        f"'stops IN' with only reordered, shorter and re-typed Lists answered {got!r}, expected "
        f"('ConditionalCheckFailedException', {_UNMET!r})"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == original, f"item after the unmet IN condition is {item!r}, expected {original!r}"

    resp = bump({":a": reordered, ":b": {"L": [{"S": "north"}, {"N": "2"}]}})
    assert resp.get("Attributes") == {"hits": {"N": "1"}}, (
        f"'stops IN' with an equal List among the operands returned {resp.get('Attributes')!r}, "
        "expected hits=1"
    )

    # A single equal List operand also matches, and a Number written as '2.0' equals '2'.
    resp = bump({":only": {"L": [{"S": "north"}, {"N": "2.0"}]}})
    assert resp.get("Attributes") == {"hits": {"N": "2"}}, (
        f"'stops IN (:only)' with an equal List returned {resp.get('Attributes')!r}, expected hits=2"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**original, "hits": {"N": "2"}}, (
        f"item after two matching IN conditions is {final!r}, expected hits=2 and stops unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
