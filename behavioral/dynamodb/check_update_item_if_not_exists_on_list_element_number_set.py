"""update-item-if-not-exists-on-list-element-number-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-on-list-element-number-set"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]


def _number_set(attr):
    """The members of a Number Set attribute as ints; fails on any other type."""
    assert set(attr) == {"NS"}, f"expected a Number Set, got {attr!r}"
    return sorted(int(n) for n in attr["NS"])


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, but returned {answer!r}")


def _gone(ddb, table):
    """Delete the table and poll until it is no longer described."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    cutoff = time.monotonic() + 120
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > cutoff:
            raise AssertionError(f"table {table} still described two minutes after the delete")
        time.sleep(2)


def _active(ddb, ctx, table):
    left = ctx.time_left()
    cutoff = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > cutoff:
            raise AssertionError("table not ACTIVE by its deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """if_not_exists on a list element keeps a stored Number Set there and, past the list's end,
    appends the default as a real set ADD merges into; with no list at all the path is refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-inelns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _gone(ddb, t))
    _active(ddb, ctx, table)

    shelf = {"pk": {"S": "shelf"}}
    ddb.put_item(TableName=table, Item={**shelf, "bins": {"L": [{"NS": ["4", "6"]}]}})
    seed = {":seed": {"NS": ["11", "12"]}}

    ddb.update_item(
        TableName=table, Key=shelf,
        UpdateExpression="SET bins[0] = if_not_exists(bins[0], :seed), "
                         "bins[5] = if_not_exists(bins[5], :seed)",
        ExpressionAttributeValues=seed,
    )
    bins = ddb.get_item(TableName=table, Key=shelf, ConsistentRead=True)["Item"]["bins"]["L"]
    assert len(bins) == 2, f"expected the stored element plus one appended, got {bins!r}"
    assert _number_set(bins[0]) == [4, 6], f"if_not_exists replaced the stored set: {bins[0]!r}"
    assert _number_set(bins[1]) == [11, 12], f"the past-the-end default landed as {bins[1]!r}"

    ddb.update_item(
        TableName=table, Key=shelf, UpdateExpression="ADD bins[1] :more",
        ExpressionAttributeValues={":more": {"NS": ["12", "13"]}},
    )
    merged = ddb.get_item(TableName=table, Key=shelf, ConsistentRead=True)["Item"]["bins"]["L"]
    assert _number_set(merged[1]) == [11, 12, 13] and _number_set(merged[0]) == [4, 6], (
        f"ADD into the appended set left the list as {merged!r}"
    )

    bare = {"pk": {"S": "bare"}}
    ddb.put_item(TableName=table, Item={**bare, "label": {"S": "empty"}})
    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=bare,
        UpdateExpression="SET bins[0] = if_not_exists(bins[0], :seed)",
        ExpressionAttributeValues=seed,
    ))
    assert got == ("ValidationException",
                   "The document path provided in the update expression is invalid for update"), (
        f"if_not_exists on an element of a missing list answered {got!r}"
    )
    left = ddb.get_item(TableName=table, Key=bare, ConsistentRead=True)["Item"]
    assert left == {**bare, "label": {"S": "empty"}}, f"the refused update changed the item: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
