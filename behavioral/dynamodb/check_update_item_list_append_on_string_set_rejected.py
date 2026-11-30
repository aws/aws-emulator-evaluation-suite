"""update-item-list-append-on-string-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-on-string-set-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"
_SS_LITERAL = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for operator "
    "or function; operator or function: list_append, operand type: SS"
)


def _wait_until_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the new table is ACTIVE, bounded by the check's own budget."""
    allowed = max(20.0, min(240.0, (ctx.time_left() or 300.0) - 45.0))
    deadline = time.monotonic() + allowed
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {status!r} for {allowed:.0f}s, never ACTIVE")
        time.sleep(2)


def _drop_table(ddb, table: str) -> None:
    """Delete the table; a table still settling answers ResourceInUseException, so back off."""
    pause = 1.0
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refused(call):
    """(code, message) of the ClientError ``call()`` raises; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """list_append takes only Lists: a stored String Set in either operand position, or a String
    Set value, is refused as a wrong operand type and nothing changes; List operands append.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ssappend-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_until_active(ddb, ctx, table)

    key = {"pk": {"S": "palette"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "colours": {"SS": ["teal", "amber"]}, "trail": {"L": [{"S": "teal"}]}},
    )
    values = {":tail": {"L": [{"S": "plum"}]}, ":shades": {"SS": ["plum"]}}

    # A stored String Set is found at evaluation; a String Set value is refused while parsing.
    attempts = (
        ("SET colours = list_append(colours, :tail)", {":tail": values[":tail"]}, _WRONG_TYPE),
        ("SET colours = list_append(:tail, colours)", {":tail": values[":tail"]}, _WRONG_TYPE),
        ("SET trail = list_append(trail, :shades)", {":shades": values[":shades"]}, _SS_LITERAL),
    )
    for expression, bound, expected in attempts:
        code, message = _refused(
            lambda e=expression, b=bound: ddb.update_item(
                TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=b
            )
        )
        assert (code, message) == ("ValidationException", expected), (
            f"{expression!r} with a String Set operand answered {code!r} {message!r}, "
            f"expected ValidationException {expected!r}"
        )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(untouched["colours"]["SS"]) == {"teal", "amber"}, (
        f"a refused list_append must leave the String Set as stored; it reads {untouched['colours']!r}"
    )
    assert untouched["trail"] == {"L": [{"S": "teal"}]}, (
        f"a refused list_append must leave the List as stored; it reads {untouched['trail']!r}"
    )

    appended = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET trail = list_append(trail, :tail)",
        ExpressionAttributeValues={":tail": values[":tail"]},
        ReturnValues="UPDATED_NEW",
    )
    assert appended["Attributes"] == {"trail": {"L": [{"S": "teal"}, {"S": "plum"}]}}, (
        f"list_append(trail, :tail) on a List should append; UPDATED_NEW was "
        f"{appended.get('Attributes')!r}"
    )
    ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD colours :shades",
        ExpressionAttributeValues={":shades": values[":shades"]},
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(final["colours"]["SS"]) == {"teal", "amber", "plum"}, (
        f"ADD with a String Set value should union into the set; it reads {final['colours']!r}"
    )
    assert final["trail"] == {"L": [{"S": "teal"}, {"S": "plum"}]}, (
        f"the List should hold exactly the one accepted append; it reads {final['trail']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
