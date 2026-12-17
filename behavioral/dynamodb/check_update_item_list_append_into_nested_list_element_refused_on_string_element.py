"""update-item-list-append-into-nested-list-element-refused-on-string-element."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-into-nested-list-element-refused-on-string-element"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _wait_s(ctx, floor_s: float = 30.0, cap_s: float = 240.0) -> float:
    """How long a table wait may run: the runner's remaining time less a reserve, within bounds."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 45.0))


def _until_active(ctx, ddb, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE; raise when the wait budget is spent."""
    stop = time.monotonic() + _wait_s(ctx)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table {table!r} still {status!r} when its wait ran out")
        time.sleep(1.0)


def _drop(ctx, ddb, table: str) -> None:
    """Delete the table and poll until DescribeTable reports it gone; other errors raise."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + _wait_s(ctx)
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {table!r} was still listed after its delete")
        time.sleep(1.0)


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that goes through fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """list_append on a list-index path appends inside a nested List element, but the same call on
    an element holding a String is refused as a wrong operand type and the item is left as it was.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nestidx-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ctx, ddb, table))
    _until_active(ctx, ddb, table)

    key = {"pk": {"S": "rack-7"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "rows": {"L": [{"L": [{"S": "north"}]}, {"S": "loose"}]}},
    )
    extra = {":extra": {"L": [{"S": "south"}]}}

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #r[0] = list_append(#r[0], :extra)",
        ExpressionAttributeNames={"#r": "rows"}, ExpressionAttributeValues=extra,
    )
    grown = {"L": [{"L": [{"S": "north"}, {"S": "south"}]}, {"S": "loose"}]}
    after_control = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_control["rows"] == grown, (
        f"appending into the nested list at rows[0] left rows as {after_control['rows']!r}"
    )

    code, message = _refused(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #r[1] = list_append(#r[1], :extra)",
        ExpressionAttributeNames={"#r": "rows"}, ExpressionAttributeValues=extra,
    ))
    assert (code, message) == ("ValidationException", _BAD_OPERAND), (
        f"list_append on the String element rows[1] answered {code!r}: {message!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "rows": grown}, (
        f"the refused append changed the item; it now reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
