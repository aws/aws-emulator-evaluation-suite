"""update-condition-size-of-nested-and-empty-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-size-of-nested-and-empty-list"
GROUP = "condition-expression-functions"
SERVICES = ["dynamodb"]

UNMET = "The conditional request failed"


def _refused(call):
    """The (code, message) pair ``call`` is refused with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem was expected to be refused but returned {answer!r}")


def _until_active(ddb, name, budget_s):
    """Read DescribeTable until the table is ACTIVE; raise when ``budget_s`` elapses first."""
    stop = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop(ddb, name, budget_s):
    """Delete the table and read until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name!r} still listed {budget_s:.0f}s after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() on a List held in a map member counts its elements and on an empty List is 0, so
    conditions matching those counts apply the update and an off-by-one count fails it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-sizelst-")
    budget_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "cart", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "cart", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name, budget_s))
    _until_active(ddb, table, budget_s)

    key = {"cart": {"S": "basket-12"}}
    stored = {
        **key,
        "basket_doc": {"M": {"line_items": {"L": [{"S": "tea"}, {"N": "2"}, {"M": {}}]}}},
        "coupon_list": {"L": []},
        "cart_phase": {"S": "open"},
    }
    ddb.put_item(TableName=table, Item=stored)

    def guarded(condition, lines, empty):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET cart_phase = :next",
            ConditionExpression=condition,
            ExpressionAttributeValues={":next": {"S": "checked"}, ":lines": {"N": lines},
                                       ":empty": {"N": empty}},
        )

    condition = "size(basket_doc.line_items) = :lines AND size(coupon_list) = :empty"
    for lines, empty in (("2", "0"), ("4", "0"), ("3", "1")):
        got = _refused(lambda a=lines, b=empty: guarded(condition, a, b))
        assert got == ("ConditionalCheckFailedException", UNMET), (
            f"size(basket_doc.line_items) = {lines} AND size(coupon_list) = {empty} over a 3-element and an "
            f"empty list answered {got!r}, expected ('ConditionalCheckFailedException', {UNMET!r})"
        )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == stored, f"item after the unmet conditions is {item!r}, expected {stored!r}"

    guarded(condition, "3", "0")
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "cart_phase": {"S": "checked"}}, (
        f"item after the matching size() condition is {final!r}, expected cart_phase='checked'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
