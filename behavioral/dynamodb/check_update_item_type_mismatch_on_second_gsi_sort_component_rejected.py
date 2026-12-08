"""update-item-type-mismatch-on-second-gsi-sort-component-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-type-mismatch-on-second-gsi-sort-component-rejected"
GROUP = "gsi"
SERVICES = ["dynamodb"]

_INDEX = "by-route-and-stop"


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only its not-found code means already gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(ctx, read, ok, *, cap_s: float = 120.0, every_s: float = 2.0):
    """Repeat ``read()`` until ``ok(value)``; raise with the last value when the bound is spent."""
    stop = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        left = ctx.time_left()
        if time.monotonic() >= stop or (left is not None and left <= every_s + 30):
            raise AssertionError(f"condition never held; last value {value!r}")
        time.sleep(every_s)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem setting a GSI's second sort-key attribute to the wrong type is refused naming
    that attribute and the index, leaving the item and its index entry as they were; a well-typed
    SET of the same attribute moves the index entry.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-msk-updtype-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "trip", "AttributeType": "S"},
            {"AttributeName": "line", "AttributeType": "S"},
            {"AttributeName": "dir", "AttributeType": "S"},
            {"AttributeName": "stop", "AttributeType": "N"},
        ],
        KeySchema=[{"AttributeName": "trip", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [
                {"AttributeName": "line", "KeyType": "HASH"},
                {"AttributeName": "dir", "KeyType": "RANGE"},
                {"AttributeName": "stop", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"trip": {"S": "t-1"}}
    original = {**key, "line": {"S": "L7"}, "dir": {"S": "east"}, "stop": {"N": "4"}}
    ddb.put_item(TableName=table, Item=original)

    def stored():
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")

    def at_stop(n: str):
        return ddb.query(
            TableName=table, IndexName=_INDEX,
            KeyConditionExpression="line = :l AND dir = :d AND #st = :n",
            ExpressionAttributeNames={"#st": "stop"},
            ExpressionAttributeValues={":l": {"S": "L7"}, ":d": {"S": "east"}, ":n": {"N": n}},
        )["Items"]

    first = _until(ctx, lambda: at_stop("4"), lambda found: len(found) > 0)
    assert [h["trip"]["S"] for h in first] == ["t-1"], f"the index held {first!r} at stop 4"

    def set_stop(value: dict):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET #st = :v",
            ExpressionAttributeNames={"#st": "stop"}, ExpressionAttributeValues={":v": value},
        )

    code, message = _refusal(lambda: set_stop({"S": "9"}))
    expected = (
        "One or more parameter values were invalid: Type mismatch for Index Key stop "
        f"Expected: N Actual: S IndexName: {_INDEX}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"SET of a string into the Number sort-key attribute must be refused as "
        f"{('ValidationException', expected)!r}; got {(code, message)!r}"
    )
    assert stored() == original, f"the refused UpdateItem changed the item to {stored()!r}"
    kept, wrong = at_stop("4"), at_stop("9")
    assert [h["trip"]["S"] for h in kept] == ["t-1"] and wrong == [], (
        f"after the refused UpdateItem the index held {kept!r} at stop 4 and {wrong!r} at stop 9"
    )

    set_stop({"N": "9"})
    assert stored() == {**original, "stop": {"N": "9"}}, f"the well-typed SET stored {stored()!r}"
    moved = _until(ctx, lambda: (at_stop("9"), at_stop("4")), lambda r: len(r[0]) == 1 and not r[1])
    assert [h["trip"]["S"] for h in moved[0]] == ["t-1"], f"the index held {moved[0]!r} at stop 9"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
