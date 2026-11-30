"""update-delete-from-binary-scalar-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-delete-from-binary-scalar-attribute-rejected"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]

_RUNTIME_TYPE = "An operand in the update expression has an incorrect data type"
_SCALAR_OPERAND = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator: DELETE, operand type: Binary, "
    "typeSet: ALLOWED_FOR_DELETE_OPERAND"
)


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE of a binary set from a stored Binary scalar is refused and leaves the item intact,
    while the same DELETE on a stored binary set removes exactly the listed members.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-delbin-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    _until_active(ctx, ddb, table)

    key = {"id": {"S": "blob-3"}}
    original = {
        **key,
        "digest": {"B": b"\x0a\x0b"},
        "chunks": {"BS": [b"\x0a", b"\x0b", b"\x0c"]},
    }
    ddb.put_item(TableName=table, Item=original)

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="DELETE digest :drop",
        ExpressionAttributeValues={":drop": {"BS": [b"\x0a"]}},
    ))
    assert got == ("ValidationException", _RUNTIME_TYPE), (
        f"DELETE of a binary set from a stored Binary scalar gave {got!r}"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="DELETE chunks :drop",
        ExpressionAttributeValues={":drop": {"B": b"\x0a"}},
    ))
    assert got == ("ValidationException", _SCALAR_OPERAND), (
        f"DELETE with a Binary scalar operand on a stored binary set gave {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item") or {}
    assert {k: v for k, v in stored.items() if k != "chunks"} == {
        **key, "digest": original["digest"],
    }, f"the refused DELETE changed the item to {stored!r}"
    assert sorted(stored.get("chunks", {}).get("BS", [])) == [b"\x0a", b"\x0b", b"\x0c"], (
        f"the refused DELETE changed the binary set to {stored.get('chunks')!r}"
    )

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="DELETE chunks :drop",
        ExpressionAttributeValues={":drop": {"BS": [b"\x0a", b"\x0c"]}},
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["chunks"] == {"BS": [b"\x0b"]}, (
        f"DELETE on the stored binary set left {after['chunks']!r}"
    )
    assert after["digest"] == original["digest"], (
        f"the Binary scalar changed to {after['digest']!r} though no update touched it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
