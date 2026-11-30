"""update-item-nested-path-into-binary-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-nested-path-into-binary-set-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"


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


def _as_set(value: dict) -> set:
    return {bytes(b) for b in value["BS"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Binary Set has no addressable members: an update path indexing into it or naming a key
    under it is refused and the set is left as stored, while the same index on a List works.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bspath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_until_active(ddb, ctx, table)

    key = {"pk": {"S": "set-holder"}}
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "chunks": {"BS": [b"\x0a", b"\x0b"]},
            "frames": {"L": [{"B": b"\x0a"}, {"B": b"\x0b"}]},
        },
    )
    piece = {":piece": {"B": b"\x0c"}}

    for expression, names in (
        ("SET chunks[0] = :piece", None),
        ("SET chunks.#part = :piece", {"#part": "part"}),
    ):
        extra = {"ExpressionAttributeNames": names} if names else {}
        code, message = _refused(
            lambda e=expression, x=extra: ddb.update_item(
                TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=piece, **x
            )
        )
        assert (code, message) == ("ValidationException", _BAD_PATH), (
            f"{expression!r} on a BS attribute answered {code!r} {message!r}, "
            f"expected ValidationException {_BAD_PATH!r}"
        )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _as_set(untouched["chunks"]) == {b"\x0a", b"\x0b"}, (
        f"a refused path must leave the Binary Set as stored; it reads {untouched['chunks']!r}"
    )

    listed = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET frames[0] = :piece",
        ExpressionAttributeValues=piece,
        ReturnValues="UPDATED_NEW",
    )
    assert listed["Attributes"] == {"frames": {"L": [{"B": b"\x0c"}]}}, (
        f"SET frames[0] on a List should replace its first element; UPDATED_NEW was "
        f"{listed.get('Attributes')!r}"
    )

    ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD chunks :more",
        ExpressionAttributeValues={":more": {"BS": [b"\x0c"]}},
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _as_set(final["chunks"]) == {b"\x0a", b"\x0b", b"\x0c"}, (
        f"ADD on the whole Binary Set should union the new member; it reads {final['chunks']!r}"
    )
    assert final["frames"] == {"L": [{"B": b"\x0c"}, {"B": b"\x0b"}]}, (
        f"the List should hold the replaced first element and the original second; "
        f"it reads {final['frames']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
