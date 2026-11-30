"""update-condition-string-between-is-inclusive-and-byte-ordered."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-string-between-is-inclusive-and-byte-ordered"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name):
    def undo():
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _until_active(ctx, ddb, name):
    """Read the table every 2 s until it is ACTIVE, within the time the check has left."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        assert time.monotonic() < deadline, f"table still {status!r} at the deadline"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition `s BETWEEN :lo AND :hi` on a String attribute holds within and at
    both bounds by UTF-8 byte order, and is false, not invalid, for Number bounds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-strbtw-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    _until_active(ctx, ddb, table)

    key = {"id": {"S": "row-1"}}
    glyph = "\U0001F600"
    ddb.put_item(TableName=table, Item={
        **key, "grade": {"S": "kilo"}, "glyph": {"S": glyph}, "hits": {"N": "0"},
    })

    def bump(lo, hi, path="grade"):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="ADD hits :one",
            ConditionExpression=f"{path} BETWEEN :lo AND :hi",
            ExpressionAttributeValues={":one": {"N": "1"}, ":lo": lo, ":hi": hi},
            ReturnValues="UPDATED_NEW",
        )

    inside = bump({"S": "alpha"}, {"S": "zulu"})
    assert inside["Attributes"] == {"hits": {"N": "1"}}, (
        f"'kilo' BETWEEN 'alpha' AND 'zulu' returned {inside.get('Attributes')!r}"
    )
    at_both = bump({"S": "kilo"}, {"S": "kilo"})
    assert at_both["Attributes"] == {"hits": {"N": "2"}}, (
        f"'kilo' BETWEEN 'kilo' AND 'kilo' returned {at_both.get('Attributes')!r}"
    )
    at_upper = bump({"S": "k"}, {"S": "kilo"})
    assert at_upper["Attributes"] == {"hits": {"N": "3"}}, (
        f"'kilo' BETWEEN 'k' AND 'kilo' returned {at_upper.get('Attributes')!r}"
    )

    # Upper-case letters sort before lower-case ones in UTF-8, so 'kilo' is above 'ZULU'.
    got = _refusal(lambda: bump({"S": "ALPHA"}, {"S": "ZULU"}))
    assert got == _FAILED, f"'kilo' BETWEEN 'ALPHA' AND 'ZULU' gave {got!r}"
    got = _refusal(lambda: bump({"S": "kilp"}, {"S": "zulu"}))
    assert got == _FAILED, f"'kilo' BETWEEN 'kilp' AND 'zulu' gave {got!r}"
    got = _refusal(lambda: bump({"N": "1"}, {"N": "9"}))
    assert got == _FAILED, f"a String attribute BETWEEN two Number bounds gave {got!r}"

    # U+1F600 encodes as F0 9F 98 80 in UTF-8, above U+FFFD (EF BF BD) and below U+D7FF
    # (ED 9F BF) only in UTF-16 code units (D83D DE00), so these two bound pairs tell the
    # byte order apart from a code-unit order.
    above_bmp = bump({"S": "\uFFFD"}, {"S": "\U0001F601"}, path="glyph")
    assert above_bmp["Attributes"] == {"hits": {"N": "4"}}, (
        f"U+1F600 BETWEEN U+FFFD AND U+1F601 returned {above_bmp.get('Attributes')!r}"
    )
    got = _refusal(lambda: bump({"S": "\uD7FF"}, {"S": "\uFFFD"}, path="glyph"))
    assert got == _FAILED, f"U+1F600 BETWEEN U+D7FF AND U+FFFD gave {got!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == {**key, "grade": {"S": "kilo"}, "glyph": {"S": glyph}, "hits": {"N": "4"}}, (
        f"after four holding and four failing conditions the item is {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
