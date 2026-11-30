"""update-item-remove-list-index-on-binary-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-remove-list-index-on-binary-set-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_table(ddb, name, budget_s):
    """Delete the table and poll until DescribeTable answers not-found."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table still present {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _await_active(ddb, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table status {status!r} after {budget_s:.0f}s, expected ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """REMOVE with a list index on a Binary Set attribute is refused as an invalid document path and
    leaves the set intact, while the same REMOVE on a List removes the element and shifts the rest.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bsidx-")
    wait_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name, wait_s))
    _await_active(ddb, table, wait_s)

    key = {"pk": {"S": "blob-holder"}}
    original = {
        **key,
        "chunks": {"BS": [b"\x0a", b"\x0b", b"\x0c"]},
        "frames": {"L": [{"B": b"\x0a"}, {"B": b"\x0b"}, {"B": b"\x0c"}]},
    }
    ddb.put_item(TableName=table, Item=original)

    # Legal neighbour: the same index form on a List attribute removes that element.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE frames[0]")
    shifted = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert shifted["frames"] == {"L": [{"B": b"\x0b"}, {"B": b"\x0c"}]}, (
        f"REMOVE frames[0] on a List left {shifted['frames']!r}, expected the two later "
        "elements shifted down"
    )

    for expr in ("REMOVE chunks[0]", "REMOVE chunks[2]", "REMOVE frames[0], chunks[1]"):
        got = _refusal(lambda e=expr: ddb.update_item(TableName=table, Key=key, UpdateExpression=e))
        assert got == ("ValidationException", _BAD_PATH), (
            f"{expr!r} with chunks stored as BS answered {got!r}, expected "
            f"('ValidationException', {_BAD_PATH!r})"
        )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item is not None, "the item vanished after the refused updates"
    assert sorted(item["chunks"]["BS"]) == [b"\x0a", b"\x0b", b"\x0c"], (
        f"chunks after the refused index REMOVEs is {item['chunks']!r}, expected the three bytes intact"
    )
    assert item["frames"] == {"L": [{"B": b"\x0b"}, {"B": b"\x0c"}]}, (
        f"frames after a refused multi-action update is {item['frames']!r}; no action may apply"
    )

    # A set loses members by value through DELETE, and the whole attribute through REMOVE.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE chunks :gone",
        ExpressionAttributeValues={":gone": {"BS": [b"\x0a"]}},
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(after["chunks"]["BS"]) == [b"\x0b", b"\x0c"], (
        f"DELETE chunks of one member left {after['chunks']!r}, expected the other two"
    )
    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE chunks")
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert "chunks" not in final, f"REMOVE chunks left the attribute in place: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
