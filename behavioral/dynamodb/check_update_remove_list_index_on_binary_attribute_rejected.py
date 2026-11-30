"""update-remove-list-index-on-binary-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-remove-list-index-on-binary-attribute-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


def _gone(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _until_active(ctx, ddb, table: str) -> None:
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE; last status {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """REMOVE with a list index is refused when the attribute holds Binary, leaving it intact,
    while the same REMOVE on a List shifts its elements and a plain REMOVE drops the Binary.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-rmbin-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _gone(ddb, t))
    _until_active(ctx, ddb, table)

    key = {"id": {"S": "row-1"}}
    raw = bytes([0x00, 0x7F, 0x80, 0xFF])
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "chunk": {"B": raw},
            "queue": {"L": [{"S": "first"}, {"S": "second"}, {"S": "third"}]},
        },
    )
    names = {"#c": "chunk", "#q": "queue"}

    # Legal neighbour: the same REMOVE-by-index on a List attribute.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE #q[0]",
                    ExpressionAttributeNames={"#q": "queue"})
    after_list = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_list["queue"] == {"L": [{"S": "second"}, {"S": "third"}]}, (
        f"REMOVE queue[0] on a 3-element list left {after_list['queue']!r}"
    )

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE #c[0]",
        ExpressionAttributeNames={"#c": "chunk"},
    ))
    assert (code, message) == ("ValidationException", _BAD_PATH), (
        f"REMOVE chunk[0] on a Binary attribute answered {code!r} {message!r}"
    )

    # A refused index on one attribute fails the whole expression, list action included.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE #q[0], #c[1]",
        ExpressionAttributeNames=names,
    ))
    assert (code, message) == ("ValidationException", _BAD_PATH), (
        f"REMOVE queue[0], chunk[1] answered {code!r} {message!r}"
    )

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held["chunk"] == {"B": raw}, f"the refused REMOVEs changed chunk to {held['chunk']!r}"
    assert held["queue"] == {"L": [{"S": "second"}, {"S": "third"}]}, (
        f"the refused two-action REMOVE still changed queue to {held['queue']!r}"
    )

    # Without the index the Binary attribute is removable.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE #c",
                    ExpressionAttributeNames={"#c": "chunk"})
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(final) == ["id", "queue"], f"after REMOVE chunk the item holds {sorted(final)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
