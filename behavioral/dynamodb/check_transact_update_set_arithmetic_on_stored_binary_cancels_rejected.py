"""transact-update-set-arithmetic-on-stored-binary-cancels-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-update-set-arithmetic-on-stored-binary-cancels-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_CANCELLED = (
    "TransactionCanceledException",
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[ValidationError, None]",
)
_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _cleanup(undo, *absent: str):
    """Teardown callable; it returns quietly only when the error says the resource is absent."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _until_active(ctx, ddb, table: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 40.0))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("the table did not become ACTIVE within the wait")
        time.sleep(2)


def _cancel_of(fn) -> dict:
    """Error response of a transaction that must be cancelled; raises if it commits."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"arithmetic on a binary attribute committed: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In TransactWriteItems, SET x = x + :n and x - :n on a stored Binary x cancel the transaction
    on that member with ValidationError and write nothing; the same arithmetic on a Number commits.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txbin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    _until_active(ctx, ddb, table)

    key = {"pk": {"S": "blob-holder"}}
    original = {**key, "digest": {"B": b"\x00\x07\xfe"}, "stock": {"N": "12"}}
    ddb.put_item(TableName=table, Item=original)
    log_key = {"pk": {"S": "ledger"}}

    def batch(expression: str) -> list:
        return [
            {"Update": {
                "TableName": table, "Key": key, "UpdateExpression": expression,
                "ExpressionAttributeValues": {":n": {"N": "5"}},
            }},
            {"Put": {"TableName": table, "Item": {**log_key, "entry": {"S": "written"}}}},
        ]

    for expression in ("SET digest = digest + :n", "SET digest = digest - :n"):
        resp = _cancel_of(lambda e=expression: ddb.transact_write_items(TransactItems=batch(e)))
        got = (resp["Error"]["Code"], resp["Error"]["Message"])
        assert got == _CANCELLED, f"{expression!r} answered {got!r}, expected {_CANCELLED!r}"
        reasons = resp.get("CancellationReasons")
        assert reasons == [{"Code": "ValidationError", "Message": _BAD_OPERAND}, {"Code": "None"}], (
            f"{expression!r} reported cancellation reasons {reasons!r}"
        )
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        assert item == original, f"after the cancelled {expression!r} the item read {item!r}"
        ledger = ddb.get_item(TableName=table, Key=log_key, ConsistentRead=True)
        assert "Item" not in ledger, f"the cancelled {expression!r} wrote its Put: {ledger['Item']!r}"

    ddb.transact_write_items(TransactItems=batch("SET stock = stock - :n"))
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == {**original, "stock": {"N": "7"}}, f"12 - 5 on a Number left the item {item!r}"
    ledger = ddb.get_item(TableName=table, Key=log_key, ConsistentRead=True).get("Item")
    assert ledger == {**log_key, "entry": {"S": "written"}}, f"the committed Put read {ledger!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
