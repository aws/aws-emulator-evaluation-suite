"""transact-update-add-number-set-onto-stored-number-set-unions."""
from __future__ import annotations

import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-update-add-number-set-onto-stored-number-set-unions"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_CANCELLED = (
    "TransactionCanceledException",
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[ValidationError]",
)
_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _safe_delete(undo, *gone: str):
    """Run a delete in cleanup; any error but the resource's not-found codes propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _wait_ready(ctx, ddb, table: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 40.0))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("the table did not reach ACTIVE")
        time.sleep(2)


def _numeric(attr: dict) -> list:
    return sorted(Decimal(v) for v in attr["NS"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Update with ADD of a Number Set onto a stored Number Set commits the
    union by numeric value (1.50 merges with 1.5); a String Set operand there cancels instead.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_safe_delete(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    _wait_ready(ctx, ddb, table)

    key = {"pk": {"S": "lanes"}}
    ddb.put_item(TableName=table, Item={**key, "open": {"NS": ["1.5", "3"]}, "zone": {"S": "north"}})

    def add(operand: dict) -> list:
        return [{"Update": {
            "TableName": table, "Key": key, "UpdateExpression": "ADD #o :more",
            "ExpressionAttributeNames": {"#o": "open"},
            "ExpressionAttributeValues": {":more": operand},
        }}]

    try:
        out = ddb.transact_write_items(TransactItems=add({"SS": ["7"]}))
    except ClientError as exc:
        resp = exc.response
    else:
        raise AssertionError(f"ADD of a String Set onto a Number Set committed: {out!r}")
    got = (resp["Error"]["Code"], resp["Error"]["Message"])
    assert got == _CANCELLED, f"the String Set operand answered {got!r}, expected {_CANCELLED!r}"
    reasons = resp.get("CancellationReasons")
    assert reasons == [{"Code": "ValidationError", "Message": _BAD_OPERAND}], f"reasons {reasons!r}"
    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _numeric(held["open"]) == [Decimal("1.5"), Decimal("3")], f"open became {held['open']!r}"

    ddb.transact_write_items(TransactItems=add({"NS": ["5", "1.50", "2"]}))
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _numeric(item["open"]) == [Decimal("1.5"), Decimal("2"), Decimal("3"), Decimal("5")], (
        f"the committed ADD left open as {item['open']!r}, expected the set 1.5, 2, 3, 5"
    )
    assert item["zone"] == {"S": "north"}, f"a sibling attribute changed to {item['zone']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
