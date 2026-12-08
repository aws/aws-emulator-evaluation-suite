"""put-item-type-mismatch-on-second-gsi-sort-component-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-type-mismatch-on-second-gsi-sort-component-rejected"
GROUP = "gsi"
SERVICES = ["dynamodb"]

_INDEX = "by-shelf-and-level"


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
    """PutItem whose second GSI sort-key attribute has the wrong type is refused naming that
    attribute and the index, and writes nothing; the same item with the declared type is stored
    and indexed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.DesignPattern.MultiAttributeKeys.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-msk-puttype-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "outlet", "AttributeType": "S"},
            {"AttributeName": "shelf", "AttributeType": "S"},
            {"AttributeName": "level", "AttributeType": "N"},
        ],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [
                {"AttributeName": "outlet", "KeyType": "HASH"},
                {"AttributeName": "shelf", "KeyType": "RANGE"},
                {"AttributeName": "level", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    def item(level: dict) -> dict:
        return {"sku": {"S": "sku-1"}, "outlet": {"S": "north"}, "shelf": {"S": "A"}, "level": level}

    def stored():
        return ddb.get_item(TableName=table, Key={"sku": {"S": "sku-1"}}, ConsistentRead=True).get("Item")

    code, message = _refusal(lambda: ddb.put_item(TableName=table, Item=item({"S": "3"})))
    expected = (
        "One or more parameter values were invalid: Type mismatch for Index Key level "
        f"Expected: N Actual: S IndexName: {_INDEX}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a string in the Number sort-key attribute must be refused as {('ValidationException', expected)!r}; "
        f"got {(code, message)!r}"
    )
    assert stored() is None, f"the refused PutItem left an item behind: {stored()!r}"

    ddb.put_item(TableName=table, Item=item({"N": "3"}))
    assert stored() == item({"N": "3"}), f"the well-typed PutItem stored {stored()!r}"

    hits = _until(ctx, lambda: ddb.query(
        TableName=table, IndexName=_INDEX,
        KeyConditionExpression="outlet = :s AND shelf = :h AND #lv = :l",
        ExpressionAttributeNames={"#lv": "level"},
        ExpressionAttributeValues={":s": {"S": "north"}, ":h": {"S": "A"}, ":l": {"N": "3"}},
    )["Items"], lambda found: len(found) > 0)
    assert [h["sku"]["S"] for h in hits] == ["sku-1"], f"the index query returned {hits!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
