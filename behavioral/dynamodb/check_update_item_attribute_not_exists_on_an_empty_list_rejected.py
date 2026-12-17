"""update-item-attribute-not-exists-on-an-empty-list-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-an-empty-list-rejected"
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


def _refused(fn) -> ClientError:
    """The ClientError a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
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


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An empty list is a present attribute, so attribute_not_exists on it refuses the UpdateItem
    and leaves the item as it was; once the list is removed, the identical guarded write applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-anl-")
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

    key = {"pk": {"S": "queue-1"}}
    original = {**key, "steps": {"L": []}, "owner": {"S": "ops"}}
    ddb.put_item(TableName=table, Item=original)

    def seed():
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET steps = :first",
            ConditionExpression="attribute_not_exists(steps)",
            ExpressionAttributeValues={":first": {"L": [{"S": "boot"}]}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
            ReturnValues="ALL_NEW",
        )

    exc = _refused(seed)
    err = exc.response["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on the empty list answered {got!r}"
    )
    assert exc.response.get("Item") == original, (
        f"the refusal carried {exc.response.get('Item')!r}, expected the item as stored"
    )
    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal == original, f"the refused write changed the item to {after_refusal!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE steps")
    applied = seed()
    assert applied["Attributes"] == {**key, "steps": {"L": [{"S": "boot"}]},
                                     "owner": {"S": "ops"}}, (
        f"the guarded write after REMOVE returned {applied.get('Attributes')!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["steps"] == {"L": [{"S": "boot"}]}, (
        f"steps read back as {final.get('steps')!r} after the guarded write applied"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
