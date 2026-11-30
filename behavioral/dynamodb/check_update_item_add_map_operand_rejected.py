"""update-item-add-map-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-map-operand-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_MAP_OPERAND = (
    "ValidationException",
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator: ADD, operand type: MAP, typeSet: ALLOWED_FOR_ADD_OPERAND",
)
_STORED_MAP = ("ValidationException", "An operand in the update expression has an incorrect data type")


def _undo_or_raise(undo, *missing):
    """Teardown wrapper: swallow only the named not-found codes."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _rejection(fn) -> tuple:
    """(code, message) of the ClientError from ``fn``; an accepted call raises."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was accepted when a refusal was expected: {res!r}")


def _active(ddb, ctx, table: str) -> None:
    left = ctx.time_left()
    limit = time.monotonic() + max(30.0, (left if left is not None else 180.0) - 60.0)
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > limit:
            raise AssertionError(f"table {table} is not ACTIVE before its wait expired")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem ADD takes only a number or a set: a map operand is refused on a number or an
    absent attribute, a set onto a stored map is refused, and only number and set ADDs apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-add-map-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo_or_raise(lambda: ddb.delete_table(TableName=table),
                                  "ResourceNotFoundException"))
    _active(ddb, ctx, table)

    key = {"acct": {"S": "ledger-19"}}
    prefs = {"M": {"tone": {"S": "quiet"}}}
    ddb.put_item(TableName=table, Item={**key, "credits": {"N": "7"}, "badges": {"SS": ["early"]},
                                        "prefs": prefs})
    bonus = {"M": {"credits": {"N": "1"}}}

    def item() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    got = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD credits :bonus",
        ExpressionAttributeValues={":bonus": bonus},
    ))
    assert got == _MAP_OPERAND, f"ADD of a map onto a stored number answered {got!r}"

    got = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD extras :bonus",
        ExpressionAttributeValues={":bonus": bonus},
    ))
    assert got == _MAP_OPERAND, f"ADD of a map onto an absent attribute answered {got!r}"

    got = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD prefs :more",
        ExpressionAttributeValues={":more": {"NS": ["3"]}},
    ))
    assert got == _STORED_MAP, f"ADD of a number set onto a stored map answered {got!r}"

    now = item()
    assert now == {**key, "credits": {"N": "7"}, "badges": {"SS": ["early"]}, "prefs": prefs}, (
        f"refused ADDs changed the item to {now!r}"
    )

    # The legal neighbours: a number onto the number, a string set onto the string set.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD credits :n, badges :s",
        ExpressionAttributeValues={":n": {"N": "5"}, ":s": {"SS": ["veteran"]}},
    )
    now = item()
    assert now["credits"] == {"N": "12"}, f"ADD 5 onto 7 left credits {now['credits']!r}"
    assert sorted(now["badges"]["SS"]) == ["early", "veteran"], f"badges are {now['badges']!r}"
    assert now["prefs"] == prefs and "extras" not in now, f"unrelated attributes changed: {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
