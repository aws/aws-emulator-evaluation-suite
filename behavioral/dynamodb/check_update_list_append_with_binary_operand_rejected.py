"""update-list-append-with-binary-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-with-binary-operand-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {got!r}")


def _drop_table(ddb, ctx, name):
    """Delete the table and poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() or 120.0))
    while time.monotonic() < deadline:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("table still present after its delete; deadline passed")


def _until_active(ddb, ctx, name):
    """Poll DescribeTable until the table reports ACTIVE."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """list_append refuses a Binary operand stored in the item, in either argument position,
    and leaves the item untouched, while the same call on a List attribute appends.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-lappend-bin-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, ctx, table))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "doc-1"}}
    stored = {
        **key,
        "payload": {"B": b"\x00\x10\xfe"},
        "steps": {"L": [{"S": "first"}]},
    }
    ddb.put_item(TableName=table, Item=stored)
    extra = {":more": {"L": [{"S": "second"}]}}

    # The Binary attribute as the first list_append argument.
    code, msg = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET payload = list_append(payload, :more)",
        ExpressionAttributeValues=extra,
    ))
    assert (code, msg) == ("ValidationException", _WRONG_TYPE), (
        f"list_append(payload, :more) with payload stored as B answered {(code, msg)!r}, "
        f"expected {('ValidationException', _WRONG_TYPE)!r}"
    )

    # The Binary attribute as the second list_append argument.
    code, msg = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET steps = list_append(steps, payload)",
    ))
    assert (code, msg) == ("ValidationException", _WRONG_TYPE), (
        f"list_append(steps, payload) with payload stored as B answered {(code, msg)!r}, "
        f"expected {('ValidationException', _WRONG_TYPE)!r}"
    )

    after_refusals = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusals == stored, (
        f"refused list_append updates changed the item: {after_refusals!r}, expected {stored!r}"
    )

    # Legal neighbour: the identical call shape on the List attribute appends.
    resp = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET steps = list_append(steps, :more)",
        ExpressionAttributeValues=extra, ReturnValues="UPDATED_NEW",
    )
    want_steps = {"L": [{"S": "first"}, {"S": "second"}]}
    assert resp.get("Attributes") == {"steps": want_steps}, (
        f"list_append on the List attribute returned {resp.get('Attributes')!r}, "
        f"expected {{'steps': {want_steps!r}}}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "steps": want_steps}, (
        f"after the accepted append the item reads {final!r}; payload must stay B and "
        f"steps must be {want_steps!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
