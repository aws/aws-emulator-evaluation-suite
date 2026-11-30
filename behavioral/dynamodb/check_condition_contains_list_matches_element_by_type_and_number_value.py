"""condition-contains-list-matches-element-by-type-and-number-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-contains-list-matches-element-by-type-and-number-value"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update was expected to fail but succeeded: {got!r}")


def _drop_table(ddb, ctx, name):
    """Delete the table and poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() or 120.0))
    while time.monotonic() < deadline:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("table still present after its delete; deadline passed")


def _until_active(ddb, ctx, name):
    """Poll DescribeTable until the table reports ACTIVE."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """contains() on a List attribute matches an element only of the operand's own type, compares
    Numbers by value rather than by spelling, and matches a nested List and a Boolean element.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-contains-typed-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, ctx, table))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "bag-1"}}
    elements = {"L": [{"N": "5"}, {"S": "7"}, {"BOOL": True}, {"L": [{"S": "x"}]}]}
    ddb.put_item(TableName=table, Item={**key, "vals": elements, "hits": {"N": "0"}})

    def bump(operand):
        """ADD 1 to hits only when contains(vals, :v) holds."""
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD hits :one",
            ConditionExpression="contains(vals, :v)",
            ExpressionAttributeValues={":v": operand, ":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    # The element 5 is a Number and 7 is a String: the other type never matches.
    for operand in ({"S": "5"}, {"N": "7"}):
        got = _refusal(lambda o=operand: bump(o))
        assert got == _FAILED, (
            f"contains(vals, {operand!r}) over {elements!r} answered {got!r}, expected {_FAILED!r}"
        )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["hits"] == {"N": "0"} and item["vals"] == elements, (
        f"failed contains() conditions changed the item: {item!r}"
    )

    # Each holding operand applies the update exactly once.
    holding = [{"N": "5"}, {"N": "5.00"}, {"S": "7"}, {"BOOL": True}, {"L": [{"S": "x"}]}]
    for n, operand in enumerate(holding, start=1):
        resp = bump(operand)
        assert resp.get("Attributes") == {"hits": {"N": str(n)}}, (
            f"contains(vals, {operand!r}) over {elements!r} returned {resp.get('Attributes')!r}, "
            f"expected hits {n}"
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "vals": elements, "hits": {"N": str(len(holding))}}, (
        f"after {len(holding)} holding conditions the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
