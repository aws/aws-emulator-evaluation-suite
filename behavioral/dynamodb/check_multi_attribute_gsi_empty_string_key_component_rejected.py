"""multi-attribute-gsi-empty-string-key-component-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multi-attribute-gsi-empty-string-key-component-rejected"
GROUP = "multi-attribute-index"
SERVICES = ["dynamodb"]

_INDEX = "by-region-city"


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _until(ctx, read, done, what):
    """Re-read until ``done(value)``, bounded by the check's remaining time; raises with the last read."""
    left = ctx.time_left()
    left = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + left
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {left:.0f}s; last read {value!r}")
        time.sleep(1)


def _teardown_table(ddb, name):
    """Delete ``name`` and wait until it is gone; only ResourceNotFound means already deleted."""
    def undo() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
    return undo


def _empty_key_msg(attr):
    return (
        "One or more parameter values are not valid. A value specified for a secondary index key "
        "is not supported. The AttributeValue for a key attribute cannot contain an empty string "
        f"value. IndexName: {_INDEX}, IndexKey: {attr}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An empty string in any one string attribute of a multi-attribute GSI key is refused on PutItem
    and UpdateItem and writes nothing, while a non-empty value, or omitting the attribute, is accepted.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddbemptykey-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "id", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
            {"AttributeName": "city", "AttributeType": "S"},
            {"AttributeName": "rank", "AttributeType": "N"},
            {"AttributeName": "street", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [
                {"AttributeName": "region", "KeyType": "HASH"},
                {"AttributeName": "city", "KeyType": "HASH"},
                {"AttributeName": "rank", "KeyType": "RANGE"},
                {"AttributeName": "street", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def item(id_, city, street, region="west"):
        it = {"id": {"S": id_}, "region": {"S": region}, "rank": {"N": "1"}, "note": {"S": ""}}
        if city is not None:
            it["city"] = {"S": city}
        if street is not None:
            it["street"] = {"S": street}
        return it

    def stored(id_):
        return ddb.get_item(TableName=table, Key={"id": {"S": id_}}, ConsistentRead=True).get("Item")

    # The first partition-key attribute empty.
    got = _refusal(lambda: ddb.put_item(TableName=table, Item=item("bad-region", "lyon", "main", region="")))
    assert got == ("ValidationException", _empty_key_msg("region")), f"PutItem with region '' gave {got!r}"
    assert stored("bad-region") is None, "the refused PutItem stored an item"

    # The second partition-key attribute empty.
    got = _refusal(lambda: ddb.put_item(TableName=table, Item=item("bad-city", "", "main")))
    assert got == ("ValidationException", _empty_key_msg("city")), f"PutItem with city '' gave {got!r}"
    assert stored("bad-city") is None, "the refused PutItem stored an item"

    # The last sort-key attribute empty.
    got = _refusal(lambda: ddb.put_item(TableName=table, Item=item("bad-street", "lyon", "")))
    assert got == ("ValidationException", _empty_key_msg("street")), f"PutItem with street '' gave {got!r}"
    assert stored("bad-street") is None, "the refused PutItem stored an item"

    # Legal neighbours: a non-empty value, and the attribute left out (the item is not indexed);
    # an empty string in a non-key attribute is stored as written.
    good = item("good", "lyon", "main")
    ddb.put_item(TableName=table, Item=good)
    sparse = item("sparse", None, "main")
    ddb.put_item(TableName=table, Item=sparse)
    assert stored("good") == good, f"the valid item reads back as {stored('good')!r}"
    assert stored("sparse") == sparse, f"the item without city reads back as {stored('sparse')!r}"

    want = ("ValidationException", (
        "One or more parameter values are not valid. The update expression attempted to update a "
        "secondary index key to a value that is not supported. The AttributeValue for a key "
        "attribute cannot contain an empty string value."
    ))
    for attr in ("region", "city", "street"):
        got = _refusal(lambda attr=attr: ddb.update_item(
            TableName=table, Key={"id": {"S": "good"}},
            UpdateExpression="SET #k = :v",
            ExpressionAttributeNames={"#k": attr}, ExpressionAttributeValues={":v": {"S": ""}},
        ))
        assert got == want, f"UpdateItem SET {attr} = '' gave {got!r}, expected {want!r}"
        assert stored("good") == good, f"the refused UpdateItem on {attr} changed the item to {stored('good')!r}"

    ddb.update_item(
        TableName=table, Key={"id": {"S": "good"}},
        UpdateExpression="SET city = :c", ExpressionAttributeValues={":c": {"S": "nice"}},
    )

    def indexed():
        page = ddb.query(
            TableName=table, IndexName=_INDEX,
            KeyConditionExpression="#r = :r AND city = :c",
            ExpressionAttributeNames={"#r": "region"},
            ExpressionAttributeValues={":r": {"S": "west"}, ":c": {"S": "nice"}},
        )
        return sorted(i["id"]["S"] for i in page["Items"])

    _until(ctx, indexed, lambda ids: ids == ["good"], "the index partition (west, nice) holding only 'good'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
