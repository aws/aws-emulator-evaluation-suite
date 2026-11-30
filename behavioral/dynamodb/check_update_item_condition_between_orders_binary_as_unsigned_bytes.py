"""update-item-condition-between-orders-binary-as-unsigned-bytes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-between-orders-binary-as-unsigned-bytes"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _until_active(ddb, ctx, table: str) -> None:
    """Wait for TableStatus ACTIVE, never past the time the runner still allows."""
    have = ctx.time_left()
    span = max(20.0, (have if have is not None else 180.0) - 40.0)
    limit = time.monotonic() + span
    while True:
        seen = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if seen == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table not ACTIVE within {span:.0f}s (status {seen!r})")
        time.sleep(2)


def _table_teardown(ddb, table: str):
    """Delete ``table`` at cleanup, tolerating only ResourceNotFoundException."""

    def drop() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _failure(call) -> tuple:
    """(code, message) from the refusal of ``call``; an accepted update raises AssertionError."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"BETWEEN admitted a binary value outside its bounds: {resp!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`path BETWEEN lo AND hi` on a Binary attribute compares bytes as unsigned and inclusively:
    0x80 0x00 lies between 0x7f and 0x81, and at a bound equal to itself, but neither below a lower
    bound of 0x80 0x00 0x00 nor above an upper bound of 0x80.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-binrange-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_table_teardown(ddb, table))
    _until_active(ddb, ctx, table)

    key = {"doc": {"S": "digest"}}
    stored = b"\x80\x00"
    ddb.put_item(TableName=table, Item={**key, "sig": {"B": stored}, "hits": {"N": "0"}})

    def hits() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["hits"]

    def count(lo: bytes, hi: bytes):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD hits :one",
            ConditionExpression="sig BETWEEN :lo AND :hi",
            ExpressionAttributeValues={":one": {"N": "1"}, ":lo": {"B": lo}, ":hi": {"B": hi}},
        )

    # A leading 0x80 byte ranks above 0x7f only when bytes compare unsigned.
    count(b"\x7f", b"\x81")
    assert hits() == {"N": "1"}, f"0x8000 BETWEEN 0x7f AND 0x81 did not admit the update: {hits()!r}"

    # Both bounds are inclusive.
    count(stored, stored)
    assert hits() == {"N": "2"}, f"BETWEEN with both bounds equal to the value gave hits {hits()!r}"

    # Neighbour: a longer value sharing the stored prefix is greater, so the stored value is below lo.
    got = _failure(lambda: count(b"\x80\x00\x00", b"\xff"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"BETWEEN with a lower bound above the value answered {got!r}"
    )
    assert hits() == {"N": "2"}, f"a refused BETWEEN still changed hits to {hits()!r}"

    # Upper bound: 0x80 is a proper prefix of the stored value, so the value lies above hi.
    got = _failure(lambda: count(b"\x7f", b"\x80"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"BETWEEN with an upper bound below the value answered {got!r}"
    )
    assert hits() == {"N": "2"}, f"an upper-bound refusal changed hits to {hits()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
