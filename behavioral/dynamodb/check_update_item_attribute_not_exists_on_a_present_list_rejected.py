"""update-item-attribute-not-exists-on-a-present-list-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-a-present-list-rejected"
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


def _refused(fn, what: str) -> None:
    """Assert ``fn`` fails its condition with the exact code and message."""
    try:
        out = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (_CCF, _CCF_MESSAGE), f"{what} gave {got!r}, expected {(_CCF, _CCF_MESSAGE)!r}"
        return
    raise AssertionError(f"{what} was applied, but its condition is false: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_not_exists on a list attribute, or on an index inside it, refuses the update;
    on the index one past the end it holds, so a guarded SET appends exactly once.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-listnotexists-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "queue-3"}}
    steps = [{"S": "draft"}, {"S": "review"}]
    ddb.put_item(TableName=table, Item={**key, "steps": {"L": steps}})

    def guarded_set(index: int, value: str, guard: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression=f"SET #steps[{index}] = :v",
            ConditionExpression=f"attribute_not_exists({guard})",
            ExpressionAttributeNames={"#steps": "steps"},
            ExpressionAttributeValues={":v": {"S": value}},
        )

    _refused(lambda: guarded_set(2, "publish", "#steps"),
             "attribute_not_exists on the present list attribute")
    _refused(lambda: guarded_set(0, "publish", "#steps[0]"),
             "attribute_not_exists on list index 0 of a two-element list")
    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged.get("steps") == {"L": steps}, (
        f"after two refused updates the list reads {unchanged.get('steps')!r}, expected {steps!r}"
    )

    guarded_set(2, "publish", "#steps[2]")
    appended = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"L": [*steps, {"S": "publish"}]}
    assert appended.get("steps") == want, (
        f"a SET guarded by attribute_not_exists on index 2 left the list at "
        f"{appended.get('steps')!r}, expected {want!r}"
    )

    _refused(lambda: guarded_set(2, "archive", "#steps[2]"),
             "attribute_not_exists on index 2 once it was appended")
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final.get("steps") == want, (
        f"the repeated guarded append changed the list to {final.get('steps')!r}, "
        f"expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
