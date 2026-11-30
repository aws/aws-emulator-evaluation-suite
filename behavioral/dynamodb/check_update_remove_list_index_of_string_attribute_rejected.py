"""update-remove-list-index-of-string-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-remove-list-index-of-string-attribute-rejected"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]
INVALID_PATH = "The document path provided in the update expression is invalid for update"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 45.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """REMOVE path[0] needs a list at path: on a String attribute it is a ValidationException that
    applies no action, while REMOVE of index 0 of a List attribute drops it and shifts the rest down.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rmidx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _await_active(ddb, ctx, table)

    key = {"id": {"S": "queue"}}
    original = {
        **key,
        "title": {"S": "abc"},
        "steps": {"L": [{"S": "first"}, {"S": "second"}, {"S": "third"}]},
    }
    ddb.put_item(TableName=table, Item=original)

    # The refused expression also removes a list element: that action may not land either.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="REMOVE title[0], steps[0]",
    ))
    assert (code, message) == ("ValidationException", INVALID_PATH), (
        f"REMOVE of a list index on a String attribute answered {(code, message)!r}"
    )
    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == original, (
        f"the refused update must leave the item exactly as written, got {unchanged!r}"
    )

    # Legal neighbour: the same index on the List attribute is removed and the tail shifts down.
    out = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="REMOVE steps[0]",
        ReturnValues="UPDATED_NEW",
    )
    # UPDATED_NEW projects the updated path steps[0] onto the new item: the shifted-in element.
    assert out["Attributes"] == {"steps": {"L": [{"S": "second"}]}}, (
        f"UPDATED_NEW after REMOVE steps[0] was {out['Attributes']!r}, expected steps[0] of the new item"
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["steps"] == {"L": [{"S": "second"}, {"S": "third"}]}, f"stored steps are {after['steps']!r}"
    assert after["title"] == {"S": "abc"}, f"the String attribute changed to {after['title']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
