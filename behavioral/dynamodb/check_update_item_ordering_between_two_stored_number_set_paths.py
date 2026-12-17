"""update-item-ordering-between-two-stored-number-set-paths."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-ordering-between-two-stored-number-set-paths"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the conditional update went through: {answer!r}")


def _drop(ddb, table):
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 120
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {table} still listed two minutes after its delete")
        time.sleep(2)


def _await_active(ddb, ctx, table):
    left = ctx.time_left()
    stop = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while True:
        state = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table stayed {state!r} past its deadline")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """<, <=, > and >= between two stored Number Sets named by path parse and evaluate false, so
    the write fails its condition and changes nothing; between two stored Numbers they hold.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nspath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    _await_active(ddb, ctx, table)

    key = {"pk": {"S": "pair"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "low": {"NS": ["1", "2"]}, "high": {"NS": ["8", "9"]},
        "qty_low": {"N": "1"}, "qty_high": {"N": "9"}, "rev": {"N": "0"},
    })

    for op in ("<", "<=", ">", ">="):
        got = _refused(lambda op=op: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET rev = :next",
            ConditionExpression=f"low {op} high",
            ExpressionAttributeValues={":next": {"N": "1"}},
        ))
        assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"low {op} high between two stored Number Sets answered {got!r}"
        )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert untouched["rev"] == {"N": "0"}, (
        f"a refused conditional update changed rev to {untouched['rev']!r}"
    )

    # Legal neighbour: the same path-to-path comparators between two stored Numbers hold.
    for step, op in enumerate(("<", "<="), start=1):
        ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET rev = :next",
            ConditionExpression=f"qty_low {op} qty_high",
            ExpressionAttributeValues={":next": {"N": str(step)}},
        )
    for step, op in enumerate((">", ">="), start=3):
        ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET rev = :next",
            ConditionExpression=f"qty_high {op} qty_low",
            ExpressionAttributeValues={":next": {"N": str(step)}},
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["rev"] == {"N": "4"}, f"four held Number comparisons left rev at {final['rev']!r}"
    assert sorted(final["low"]["NS"]) == ["1", "2"] and sorted(final["high"]["NS"]) == ["8", "9"], (
        f"the compared sets changed: low {final['low']!r}, high {final['high']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
