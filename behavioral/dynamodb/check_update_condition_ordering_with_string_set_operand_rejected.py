"""update-condition-ordering-with-string-set-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-ordering-with-string-set-operand-rejected"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]

_SET_OPERAND = (
    "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
    "operator or function; operator or function: {op}, operand type: SS"
)
_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name):
    def undo():
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _until_active(ctx, ddb, name):
    """Read the table every 2 s until it is ACTIVE, within the time the check has left."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        assert time.monotonic() < deadline, f"table still {status!r} at the deadline"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition ordering a String Set with <, <=, > or >= is refused; a stored set
    against a String is merely false, and = between equal sets in any order lets the update land.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-ssord-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    _until_active(ctx, ddb, table)

    key = {"id": {"S": "card-4"}}
    original = {**key, "colors": {"SS": ["blue", "red"]}, "state": {"S": "open"}}
    ddb.put_item(TableName=table, Item=original)

    def mark(condition, operand):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET #st = :next",
            ConditionExpression=condition,
            ExpressionAttributeNames={"#st": "state"},
            ExpressionAttributeValues={":next": {"S": "closed"}, ":v": operand},
        )

    for op in ("<", "<=", ">", ">="):
        got = _refusal(lambda op=op: mark(f"colors {op} :v", {"SS": ["blue"]}))
        want = ("ValidationException", _SET_OPERAND.format(op=op))
        assert got == want, f"'colors {op} :v' with a String Set operand gave {got!r}"

    got = _refusal(lambda: mark("colors < :v", {"S": "zzz"}))
    assert got == _FAILED, f"a stored String Set '<' a String operand gave {got!r}"

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item") or {}
    assert {k: v for k, v in stored.items() if k != "colors"} == {
        **key, "state": original["state"],
    }, f"refused conditional updates changed the item to {stored!r}"
    assert sorted(stored.get("colors", {}).get("SS", [])) == ["blue", "red"], (
        f"refused conditional updates changed the String Set to {stored.get('colors')!r}"
    )

    mark("colors = :v", {"SS": ["red", "blue"]})
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["state"] == {"S": "closed"}, (
        f"'colors = :v' with the same members in another order left state {after['state']!r}"
    )
    assert sorted(after["colors"]["SS"]) == ["blue", "red"], (
        f"the String Set changed to {after['colors']!r} though no update touched it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
