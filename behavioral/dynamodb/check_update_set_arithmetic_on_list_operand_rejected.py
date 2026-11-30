"""update-set-arithmetic-on-list-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-set-arithmetic-on-list-operand-rejected"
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
    """SET arithmetic refuses a List attribute on either side of + and -, leaving the item as it
    was, while the same expression over a Number attribute computes the new value.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-arith-list-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, ctx, table))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "counter-1"}}
    stored = {
        **key,
        "readings": {"L": [{"N": "4"}, {"N": "6"}]},
        "tally": {"N": "40"},
    }
    ddb.put_item(TableName=table, Item=stored)
    step = {":step": {"N": "3"}}

    refused = [
        ("SET readings = readings + :step", "List as the left operand of +"),
        ("SET tally = :step + readings", "List as the right operand of +"),
        ("SET tally = :step - readings", "List as the right operand of -"),
        ("SET tally = readings - :step", "List as the left operand of -"),
    ]
    for expression, what in refused:
        code, msg = _refusal(lambda e=expression: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=step,
        ))
        assert (code, msg) == ("ValidationException", _WRONG_TYPE), (
            f"{expression!r} ({what}) answered {(code, msg)!r}, "
            f"expected {('ValidationException', _WRONG_TYPE)!r}"
        )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == stored, (
        f"refused arithmetic updates changed the item: {unchanged!r}, expected {stored!r}"
    )

    # Legal neighbour: the same arithmetic over the Number attribute.
    resp = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET tally = tally - :step",
        ExpressionAttributeValues=step, ReturnValues="UPDATED_NEW",
    )
    assert resp.get("Attributes") == {"tally": {"N": "37"}}, (
        f"SET tally = tally - :step returned {resp.get('Attributes')!r}, expected tally 37"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "tally": {"N": "37"}}, (
        f"after the accepted arithmetic the item reads {final!r}; readings must be untouched "
        "and tally must be 37"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
