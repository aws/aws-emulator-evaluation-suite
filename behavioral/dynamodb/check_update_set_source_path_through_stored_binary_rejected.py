"""update-set-source-path-through-stored-binary-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-set-source-path-through-stored-binary-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

UNRESOLVED = "The provided expression refers to an attribute that does not exist in the item"


def _refused(call):
    """The (code, message) pair ``call`` is refused with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem was expected to be refused but returned {answer!r}")


def _until_active(ddb, name, budget_s):
    """Read DescribeTable until the table is ACTIVE; raise when ``budget_s`` elapses first."""
    stop = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop(ddb, name, budget_s):
    """Delete the table and read until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name!r} still listed {budget_s:.0f}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SET whose right-hand operand dereferences a member or element of a stored Binary does not
    resolve, so the update is refused and nothing changes; the same operand under a Map is copied_val.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-binsrc-")
    budget_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "rec", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "rec", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name, budget_s))
    _until_active(ddb, table, budget_s)

    key = {"rec": {"S": "sensor-frame_bin"}}
    stored = {
        **key,
        "frame_bin": {"B": b"\x00\x01\x02\xfe"},
        "label_map": {"M": {"part_tag": {"S": "left"}}},
    }
    ddb.put_item(TableName=table, Item=stored)

    for expr in ("SET copied_val = frame_bin.part_tag", "SET copied_val = frame_bin[0]"):
        got = _refused(lambda e=expr: ddb.update_item(TableName=table, Key=key, UpdateExpression=e))
        assert got == ("ValidationException", UNRESOLVED), (
            f"{expr!r} with frame_bin stored as B answered {got!r}, expected "
            f"('ValidationException', {UNRESOLVED!r})"
        )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == stored, f"item after the refused updates is {item!r}, expected {stored!r}"

    # Legal neighbour: the same dotted source path under a stored Map resolves and is copied_val.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET copied_val = label_map.part_tag")
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "copied_val": {"S": "left"}}, (
        f"item after 'SET copied_val = label_map.part_tag' is {final!r}, expected copied_val={{'S': 'left'}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
