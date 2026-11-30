"""update-item-remove-index-on-number-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-remove-index-on-number-set-rejected"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]


def _ready(ddb, ctx, table: str) -> None:
    """Block until DescribeTable reports ACTIVE, bounded by the runner's remaining budget."""
    rest = ctx.time_left()
    allowance = max(20.0, (rest if rest is not None else 180.0) - 40.0)
    give_up = time.monotonic() + allowance
    while True:
        phase = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if phase == "ACTIVE":
            return
        if time.monotonic() > give_up:
            raise AssertionError(f"table remained {phase!r} for {allowance:.0f}s")
        time.sleep(2)


def _cleanup_table(ddb, table: str):
    """Teardown for ``table`` that raises on everything except ResourceNotFoundException."""

    def delete() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return delete


def _rejection(call) -> tuple:
    """(code, message) the refused ``call`` returns; if it is accepted the check fails."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"REMOVE of an index into a number set was accepted: {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem refuses `REMOVE path[n]` when the attribute is a Number Set, since a set has no
    positions, and leaves the item intact; the same action on a List removes that element.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nsidx-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_table(ddb, table))
    _ready(ddb, ctx, table)

    key = {"acct": {"S": "ledger"}}
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "codes": {"NS": ["11", "22", "33"]},
            "queue": {"L": [{"N": "11"}, {"N": "22"}, {"N": "33"}]},
        },
    )

    def current() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    def strip(path: str):
        return ddb.update_item(TableName=table, Key=key, UpdateExpression=f"REMOVE {path}")

    # Legal neighbour: the same index form on a List attribute removes the element and shifts.
    strip("queue[0]")
    shifted = current()
    assert shifted["queue"] == {"L": [{"N": "22"}, {"N": "33"}]}, (
        f"REMOVE queue[0] on a list left {shifted.get('queue')!r}"
    )

    got = _rejection(lambda: strip("codes[0]"))
    assert got == (
        "ValidationException",
        "The document path provided in the update expression is invalid for update",
    ), f"REMOVE codes[0] on a number set answered {got!r}"

    after = current()
    assert sorted(after["codes"]["NS"], key=int) == ["11", "22", "33"], (
        f"the refused REMOVE altered the number set to {after.get('codes')!r}"
    )
    assert after["queue"] == {"L": [{"N": "22"}, {"N": "33"}]}, (
        f"the refused update changed the list to {after.get('queue')!r}"
    )

    # The set's own removal action, DELETE, takes the element out by value.
    ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="DELETE codes :gone",
        ExpressionAttributeValues={":gone": {"NS": ["11"]}},
    )
    trimmed = current()
    assert sorted(trimmed["codes"]["NS"], key=int) == ["22", "33"], (
        f"DELETE of 11 from the number set left {trimmed.get('codes')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
