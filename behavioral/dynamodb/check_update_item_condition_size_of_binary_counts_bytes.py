"""update-item-condition-size-of-binary-counts-bytes."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-size-of-binary-counts-bytes"
GROUP = "expressions"
SERVICES = ["dynamodb"]

# Seven raw bytes that are not valid UTF-8; their base64 text is twelve characters long.
_BLOB = b"\x00\xff\xfe\x80\x01\x02\x03"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a condition, size() of a Binary attribute is its raw byte count, so a write guarded by
    that count goes through and one guarded by the base64 text length is refused, item untouched.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-sizebin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_until_active(ddb, ctx, table)

    key = {"pk": {"S": "blob-holder"}}
    ddb.put_item(TableName=table, Item={**key, "payload": {"B": _BLOB}, "hits": {"N": "0"}})
    byte_count = len(_BLOB)
    text_length = len(base64.b64encode(_BLOB))
    assert byte_count != text_length, "the fixture must tell bytes from base64 characters apart"

    accepted = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET hits = hits + :one",
        ConditionExpression="size(payload) = :n",
        ExpressionAttributeValues={":one": {"N": "1"}, ":n": {"N": str(byte_count)}},
        ReturnValues="UPDATED_NEW",
    )
    assert accepted["Attributes"] == {"hits": {"N": "1"}}, (
        f"size(payload) = {byte_count} on a {byte_count}-byte Binary should let the write through; "
        f"UPDATED_NEW was {accepted.get('Attributes')!r}"
    )

    ranged = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET hits = hits + :one",
        ConditionExpression="size(payload) BETWEEN :lo AND :hi",
        ExpressionAttributeValues={
            ":one": {"N": "1"},
            ":lo": {"N": str(byte_count)},
            ":hi": {"N": str(text_length - 1)},
        },
        ReturnValues="UPDATED_NEW",
    )
    assert ranged["Attributes"] == {"hits": {"N": "2"}}, (
        f"size(payload) BETWEEN {byte_count} AND {text_length - 1} should hold; "
        f"UPDATED_NEW was {ranged.get('Attributes')!r}"
    )

    code, message = _refused(
        lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression="size(payload) = :n",
            ExpressionAttributeValues={":one": {"N": "1"}, ":n": {"N": str(text_length)}},
        )
    )
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"size(payload) = {text_length} (the base64 length) should fail the condition; "
        f"got {code!r} {message!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["hits"] == {"N": "2"}, (
        f"only the two writes whose size() condition held may land; hits is {stored['hits']!r}"
    )
    assert stored["payload"] == {"B": _BLOB}, (
        f"the Binary attribute must read back byte for byte; got {stored['payload']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
