"""update-item-attribute-exists-holds-on-empty-binary-and-binary-list-element."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-on-empty-binary-and-binary-list-element"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _guarded_delete(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; it returns quietly only when AWS says the thing is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, inside the time the check has left."""
    limit = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists holds for a zero-length Binary attribute and for a Binary list element,
    so each guarded UpdateItem writes; an index past the list's end fails and writes nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-aeb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded_delete(lambda: ddb.delete_table(TableName=table),
                                   "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"pk": {"S": "blob-1"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "digest": {"B": b""},
        "chunks": {"L": [{"B": b"\x00\x01"}, {"B": b"\xff"}]},
        "marks": {"SS": ["start"]},
    })

    def mark(condition: str, tag: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="ADD marks :m",
            ConditionExpression=condition,
            ExpressionAttributeValues={":m": {"SS": [tag]}},
            ReturnValues="UPDATED_NEW",
        )

    first = mark("attribute_exists(digest)", "empty-binary")
    assert set(first["Attributes"]["marks"]["SS"]) == {"start", "empty-binary"}, (
        f"guard on the empty binary returned {first.get('Attributes')!r}"
    )
    second = mark("attribute_exists(chunks[1])", "list-element")
    assert set(second["Attributes"]["marks"]["SS"]) == {"start", "empty-binary", "list-element"}, (
        f"guard on the binary list element returned {second.get('Attributes')!r}"
    )

    got = _refusal(lambda: mark("attribute_exists(chunks[2])", "past-end"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on the index past the list's end answered {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(stored["marks"]["SS"]) == {"start", "empty-binary", "list-element"}, (
        f"marks read back as {stored['marks']!r}; the refused write must add nothing"
    )
    assert stored["digest"] == {"B": b""}, f"the empty binary read back as {stored['digest']!r}"
    assert stored["chunks"] == {"L": [{"B": b"\x00\x01"}, {"B": b"\xff"}]}, (
        f"the binary list read back as {stored['chunks']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
