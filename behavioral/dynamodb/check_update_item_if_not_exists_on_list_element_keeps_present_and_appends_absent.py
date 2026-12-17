"""update-item-if-not-exists-on-list-element-keeps-present-and-appends-absent."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-on-list-element-keeps-present-and-appends-absent"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _wait_limit(ctx) -> float:
    """Upper bound in seconds for one table wait, kept inside the runner's remaining budget."""
    remaining = ctx.time_left()
    return 240.0 if remaining is None else max(30.0, min(240.0, remaining - 45.0))


def _ready(ctx, ddb, table: str) -> None:
    """Poll the table until ACTIVE, raising when the wait limit passes."""
    cutoff = time.monotonic() + _wait_limit(ctx)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > cutoff:
            raise AssertionError(f"{table!r} was {status!r} at the end of its wait")
        time.sleep(1.0)


def _gone(ctx, ddb, table: str) -> None:
    """Delete the table and confirm DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    cutoff = time.monotonic() + _wait_limit(ctx)
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > cutoff:
            raise AssertionError(f"{table!r} could still be described after deletion")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """if_not_exists on a list-index path keeps an element that is there and, for an index past the
    end, evaluates to the fallback, which SET then appends after the last element.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-ineidx-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _gone(ctx, ddb, table))
    _ready(ctx, ddb, table)

    key = {"pk": {"S": "queue-9"}}
    ddb.put_item(TableName=table, Item={**key, "seats": {"L": [{"S": "ada"}, {"S": "bo"}]}})
    spare = {":spare": {"S": "cy"}}

    kept = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET seats[0] = if_not_exists(seats[0], :spare)",
        ExpressionAttributeValues=spare, ReturnValues="ALL_NEW",
    )["Attributes"]
    assert kept["seats"] == {"L": [{"S": "ada"}, {"S": "bo"}]}, (
        f"if_not_exists on the present element seats[0] rewrote seats to {kept['seats']!r}"
    )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET seats[6] = if_not_exists(seats[6], :spare)",
        ExpressionAttributeValues=spare,
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"L": [{"S": "ada"}, {"S": "bo"}, {"S": "cy"}]}
    assert item == {**key, "seats": want}, (
        f"the absent element seats[6] should take the fallback at the end; the item is {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
