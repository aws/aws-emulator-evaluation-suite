"""update-item-attribute-exists-on-binary-set-until-last-element-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-on-binary-set-until-last-element-deleted"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_CCF = "ConditionalCheckFailedException"
_CCF_MESSAGE = "The conditional request failed"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_active(ddb, ctx, table: str) -> None:
    """Read DescribeTable until the new table reports ACTIVE, within the check's time."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_exists holds for a binary set, so guarded DELETE actions apply; deleting the last
    element removes the attribute, after which the same guard refuses the update.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bsexists-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "digest-holder"}}
    low, high = b"\x00\x01", b"\xfe\xff"
    ddb.put_item(TableName=table, Item={**key, "digests": {"BS": [low, high]}})

    def drop(member: bytes):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="DELETE #d :gone",
            ConditionExpression="attribute_exists(#d)",
            ExpressionAttributeNames={"#d": "digests"},
            ExpressionAttributeValues={":gone": {"BS": [member]}},
        )

    drop(high)
    one_left = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert one_left.get("digests") == {"BS": [low]}, (
        f"after a guarded DELETE of one element the binary set reads "
        f"{one_left.get('digests')!r}, expected only {low!r}"
    )

    drop(low)
    emptied = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert emptied == key, (
        f"deleting the last element of the binary set left the item as {emptied!r}, "
        f"expected only the key {key!r}"
    )

    try:
        out = drop(low)
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"attribute_exists on the removed binary set was applied: {out!r}")
    assert got == (_CCF, _CCF_MESSAGE), (
        f"attribute_exists on the removed binary set gave {got!r}, "
        f"expected {(_CCF, _CCF_MESSAGE)!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == key, f"the refused update changed the item to {final!r}, expected {key!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
