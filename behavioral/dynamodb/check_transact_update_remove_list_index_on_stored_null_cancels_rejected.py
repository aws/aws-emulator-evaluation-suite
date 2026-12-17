"""transact-update-remove-list-index-on-stored-null-cancels-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-update-remove-list-index-on-stored-null-cancels-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_CANCELLED = (
    "TransactionCanceledException",
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[None, ValidationError]",
)
_BAD_PATH = "The document path provided in the update expression is invalid for update"


def _undo(fn, *missing: str):
    """Wrap a delete so that only the resource's not-found codes are tolerated."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _ready(ctx, ddb, table: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 40.0))
    while True:
        if ddb.describe_table(TableName=table)["Table"]["TableStatus"] == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError("the table never reached ACTIVE")
        time.sleep(2)


def _rejection(fn) -> dict:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"REMOVE of an index on a NULL attribute committed: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Update with REMOVE x[0] where x holds NULL cancels with a ValidationError
    reason and the sibling Delete is not applied; REMOVE of index 0 on a stored List commits.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    _ready(ctx, ddb, table)

    key = {"k": {"S": "queue"}}
    stored = {
        **key,
        "parked": {"NULL": True},
        "jobs": {"L": [{"S": "build"}, {"S": "test"}, {"S": "ship"}]},
    }
    ddb.put_item(TableName=table, Item=stored)
    stale_key = {"k": {"S": "stale"}}
    stale = {**stale_key, "note": {"S": "to be deleted"}}
    ddb.put_item(TableName=table, Item=stale)

    def members(path: str) -> list:
        return [
            {"Delete": {"TableName": table, "Key": stale_key}},
            {"Update": {"TableName": table, "Key": key, "UpdateExpression": f"REMOVE {path}[0]"}},
        ]

    resp = _rejection(lambda: ddb.transact_write_items(TransactItems=members("parked")))
    got = (resp["Error"]["Code"], resp["Error"]["Message"])
    assert got == _CANCELLED, f"REMOVE parked[0] answered {got!r}, expected {_CANCELLED!r}"
    reasons = resp.get("CancellationReasons")
    assert reasons == [{"Code": "None"}, {"Code": "ValidationError", "Message": _BAD_PATH}], (
        f"cancellation reasons were {reasons!r}"
    )

    kept = ddb.get_item(TableName=table, Key=stale_key, ConsistentRead=True).get("Item")
    assert kept == stale, f"the cancelled transaction applied its Delete: the item reads {kept!r}"
    same = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert same == stored, f"the cancelled transaction changed the item to {same!r}"

    ddb.transact_write_items(TransactItems=members("jobs"))
    gone = ddb.get_item(TableName=table, Key=stale_key, ConsistentRead=True)
    assert "Item" not in gone, f"the committed Delete left {gone['Item']!r}"
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after == {**stored, "jobs": {"L": [{"S": "test"}, {"S": "ship"}]}}, (
        f"REMOVE jobs[0] left the item as {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
