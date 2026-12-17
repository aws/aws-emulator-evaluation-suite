"""transact-write-items-update-add-onto-stored-null-cancels-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-update-add-onto-stored-null-cancels-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

MEMBER_REASON = "An operand in the update expression has an incorrect data type"
CANCELLED = (
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[None, ValidationError]"
)


def _cancellation(call) -> tuple[str, str, list]:
    """Code, message and CancellationReasons of a refused transaction; success fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("CancellationReasons", [])
    raise AssertionError(f"the transaction with an ADD onto NULL committed: {reply!r}")


def _remove_table(ddb, ctx, name: str) -> None:
    """Delete the table and poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(30.0, min(180.0, left - 5.0)))
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} was still present when the delete wait ran out")
        time.sleep(2)


def _wait_active(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(30.0, left - 60.0))
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} stayed {status!r} past the wait")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Update whose ADD meets an attribute stored as NULL cancels the whole
    transaction with a ValidationError reason in its slot; the same ADD onto a Number commits.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txaddnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "order", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "order", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, ctx, t))
    _wait_active(ddb, ctx, table)

    key = {"order": {"S": "basket-9"}}
    written = {**key, "discount": {"NULL": True}, "units": {"N": "1"}}
    ddb.put_item(TableName=table, Item=written)
    receipt = {"order": {"S": "receipt-9"}}

    def transact(path: str) -> dict:
        return ddb.transact_write_items(TransactItems=[
            {"Put": {"TableName": table, "Item": {**receipt, "state": {"S": "issued"}}}},
            {"Update": {
                "TableName": table, "Key": key,
                "UpdateExpression": "ADD #p :n",
                "ExpressionAttributeNames": {"#p": path},
                "ExpressionAttributeValues": {":n": {"N": "2"}},
            }},
        ])

    code, message, reasons = _cancellation(lambda: transact("discount"))
    assert (code, message) == ("TransactionCanceledException", CANCELLED), (
        f"the transaction answered {(code, message)!r}, expected TransactionCanceledException "
        f"with {CANCELLED!r}"
    )
    assert reasons == [
        {"Code": "None"}, {"Code": "ValidationError", "Message": MEMBER_REASON},
    ], f"CancellationReasons were {reasons!r}"

    missing = ddb.get_item(TableName=table, Key=receipt, ConsistentRead=True)
    assert "Item" not in missing, f"the Put of a cancelled transaction landed: {missing['Item']!r}"
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after == written, f"the cancelled Update changed the item to {after!r}"

    # Legal neighbour: the identical transaction aimed at the Number attribute commits.
    transact("units")
    issued = ddb.get_item(TableName=table, Key=receipt, ConsistentRead=True).get("Item")
    assert issued == {**receipt, "state": {"S": "issued"}}, (
        f"the committed transaction's Put reads {issued!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**written, "units": {"N": "3"}}, (
        f"after the committed ADD the item reads {final!r}, expected units 3 and discount NULL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
