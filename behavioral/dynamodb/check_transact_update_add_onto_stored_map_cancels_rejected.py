"""transact-update-add-onto-stored-map-cancels-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-update-add-onto-stored-map-cancels-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_CANCELLED = (
    "TransactionCanceledException",
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[None, ValidationError]",
)
_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _drop(undo, *gone_codes: str):
    """Cleanup that raises on any failure other than the resource already being gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_active(ctx, ddb, table: str) -> None:
    """Read DescribeTable until ACTIVE, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 40.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {status!r} past the wait")
        time.sleep(2)


def _refused(fn) -> dict:
    """The error response ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the transaction was expected to be cancelled but committed: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Update whose ADD meets a stored Map cancels with a ValidationError
    reason and applies no member, while ADD onto a stored Number in the same shape commits.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    _wait_active(ctx, ddb, table)

    key = {"id": {"S": "profile"}}
    stored = {**key, "settings": {"M": {"theme": {"S": "dark"}}}, "visits": {"N": "4"}}
    ddb.put_item(TableName=table, Item=stored)
    audit_key = {"id": {"S": "audit"}}

    def members(target: str) -> list:
        return [
            {"Put": {"TableName": table, "Item": {**audit_key, "seen": {"BOOL": True}}}},
            {"Update": {
                "TableName": table, "Key": key,
                "UpdateExpression": "ADD #t :inc",
                "ExpressionAttributeNames": {"#t": target},
                "ExpressionAttributeValues": {":inc": {"N": "3"}},
            }},
        ]

    resp = _refused(lambda: ddb.transact_write_items(TransactItems=members("settings")))
    got = (resp["Error"]["Code"], resp["Error"]["Message"])
    assert got == _CANCELLED, f"ADD onto a stored map answered {got!r}, expected {_CANCELLED!r}"
    reasons = resp.get("CancellationReasons")
    assert reasons == [{"Code": "None"}, {"Code": "ValidationError", "Message": _BAD_OPERAND}], (
        f"cancellation reasons were {reasons!r}"
    )

    audit = ddb.get_item(TableName=table, Key=audit_key, ConsistentRead=True)
    assert "Item" not in audit, f"the cancelled transaction wrote its Put: {audit.get('Item')!r}"
    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held == stored, f"the cancelled transaction changed the item to {held!r}"

    ddb.transact_write_items(TransactItems=members("visits"))
    audit = ddb.get_item(TableName=table, Key=audit_key, ConsistentRead=True).get("Item")
    assert audit == {**audit_key, "seen": {"BOOL": True}}, f"the committed Put read back as {audit!r}"
    done = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert done == {**stored, "visits": {"N": "7"}}, f"ADD 3 onto 4 left the item as {done!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
