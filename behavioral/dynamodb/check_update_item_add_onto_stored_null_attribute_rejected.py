"""update-item-add-onto-stored-null-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-onto-stored-null-attribute-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

WRONG_STORED_TYPE = "An operand in the update expression has an incorrect data type"


def _rejection(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"ADD onto a NULL attribute was accepted: {reply!r}")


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
    """ADD onto an attribute stored as NULL is refused for a Number and a String Set operand and
    changes nothing; the same ADD applies once that attribute holds a Number, and onto an absent one.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-addnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, ctx, t))
    _wait_active(ddb, ctx, table)

    key = {"acct": {"S": "ledger-1"}}
    written = {**key, "balance": {"NULL": True}, "labels": {"NULL": True}, "tally": {"N": "5"}}
    ddb.put_item(TableName=table, Item=written)

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    attempts = [
        ("ADD balance :n", {":n": {"N": "3"}}),
        ("ADD labels :s", {":s": {"SS": ["urgent"]}}),
        ("ADD tally :n, balance :n", {":n": {"N": "3"}}),
    ]
    for expression, values in attempts:
        got = _rejection(lambda e=expression, v=values: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=v,
        ))
        assert got == ("ValidationException", WRONG_STORED_TYPE), (
            f"{expression!r} onto a NULL attribute answered {got!r}, "
            f"expected {('ValidationException', WRONG_STORED_TYPE)!r}"
        )

    after = read()
    assert after == written, f"refused ADDs changed the item to {after!r}, expected {written!r}"

    # Legal neighbours: ADD onto a stored Number, and onto an attribute the item lacks.
    reply = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD tally :n, opened :n",
        ExpressionAttributeValues={":n": {"N": "3"}}, ReturnValues="UPDATED_NEW",
    )
    assert reply.get("Attributes") == {"tally": {"N": "8"}, "opened": {"N": "3"}}, (
        f"ADD onto a Number and an absent attribute returned {reply.get('Attributes')!r}"
    )

    # Replace the NULL with a Number: the identical ADD that was refused now applies.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET balance = :zero",
        ExpressionAttributeValues={":zero": {"N": "0"}},
    )
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD balance :n",
        ExpressionAttributeValues={":n": {"N": "3"}},
    )
    final = read()
    want = {**key, "balance": {"N": "3"}, "labels": {"NULL": True}, "tally": {"N": "8"},
            "opened": {"N": "3"}}
    assert final == want, f"after the accepted ADDs the item reads {final!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
