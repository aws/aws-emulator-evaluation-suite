"""update-item-list-append-of-a-list-with-itself-doubles-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-of-a-list-with-itself-doubles-it"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _poll_budget(ctx) -> float:
    """Seconds a table poll may run before it gives up, inside the runner's time left."""
    left = ctx.time_left()
    if left is None:
        return 240.0
    return max(30.0, min(240.0, left - 45.0))


def _active(ctx, ddb, table: str) -> None:
    """Return when the table reads ACTIVE; raise once the poll budget is exhausted."""
    limit = time.monotonic() + _poll_budget(ctx)
    while True:
        if ddb.describe_table(TableName=table)["Table"]["TableStatus"] == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"{table!r} did not become ACTIVE")
        time.sleep(1.0)


def _drop_table(ctx, ddb, table: str) -> None:
    """Delete the table and poll until it cannot be described; other errors propagate."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + _poll_budget(ctx)
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"{table!r} still exists after its delete")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """list_append may name one stored List as both operands, and each such update makes the
    List its own contents twice over.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-selfapp-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ctx, ddb, table))
    _active(ctx, ddb, table)

    key = {"pk": {"S": "loop-2"}}
    beat = [{"S": "tick"}, {"N": "1"}]
    ddb.put_item(TableName=table, Item={**key, "beat": {"L": beat}})

    once = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET beat = list_append(beat, beat)",
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert once == {"beat": {"L": beat * 2}}, f"one self-append returned {once!r}"

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET beat = list_append(beat, beat)",
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == {**key, "beat": {"L": beat * 4}}, (
        f"two self-appends should leave four copies of the original pair; the item is {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
