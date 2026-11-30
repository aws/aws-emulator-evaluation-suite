"""update-item-list-append-on-null-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-on-null-attribute-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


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
    """An attribute stored as NULL exists but is not a List, so list_append over it is refused as
    a wrong operand type and the NULL stays; once SET replaces it with a List, the append works.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nullappend-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_until_active(ddb, ctx, table)

    key = {"pk": {"S": "journal"}}
    ddb.put_item(TableName=table, Item={**key, "entries": {"NULL": True}})
    tail = {":tail": {"L": [{"N": "7"}]}}

    for expression in (
        "SET entries = list_append(entries, :tail)",
        "SET entries = list_append(:tail, entries)",
    ):
        code, message = _refused(
            lambda e=expression: ddb.update_item(
                TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=tail
            )
        )
        assert (code, message) == ("ValidationException", _WRONG_TYPE), (
            f"{expression!r} with entries stored as NULL answered {code!r} {message!r}, "
            f"expected ValidationException {_WRONG_TYPE!r}"
        )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert untouched["entries"] == {"NULL": True}, (
        f"a refused list_append must leave the NULL attribute as stored; it reads "
        f"{untouched['entries']!r}"
    )

    ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET entries = :empty",
        ExpressionAttributeValues={":empty": {"L": []}},
    )
    appended = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET entries = list_append(entries, :tail)",
        ExpressionAttributeValues=tail,
        ReturnValues="UPDATED_NEW",
    )
    assert appended["Attributes"] == {"entries": {"L": [{"N": "7"}]}}, (
        f"list_append over an empty List should yield the appended element; UPDATED_NEW was "
        f"{appended.get('Attributes')!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["entries"] == {"L": [{"N": "7"}]}, (
        f"the attribute should now be a one-element List; it reads {final['entries']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
