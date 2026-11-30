"""ddb-frc-update-item-setting-a-gsi-key-to-the-empty-string-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-frc-update-item-setting-a-gsi-key-to-the-empty-string-rejected"
GROUP = "item-validation"
SERVICES = ["dynamodb"]

_INDEX_EXPECTED = (
    "One or more parameter values are not valid. The update expression attempted to update a "
    "secondary index key to a value that is not supported. The AttributeValue for a key attribute "
    "cannot contain an empty string value."
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem clearing an indexed item's GSI key to '' is refused and leaves it indexed, while REMOVE drops it from the index.

    The same SET is accepted on a table with no index on tag: the empty string is barred only where it becomes a key.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    indexed = _make_table(ctx, "updgsi", gsi_on_tag=True)
    plain = _make_table(ctx, "updplain")
    record = _SEED_ITEMS[2]
    key = {"id": record["id"]}
    for name in (indexed, plain):
        ddb.put_item(TableName=name, Item=record)

    def set_tag(name, value):
        return ddb.update_item(TableName=name, Key=key, UpdateExpression="SET tag = :t",
                               ExpressionAttributeValues={":t": {"S": value}})

    # Positive control: a non-empty value is accepted and moves the item's index entry.
    set_tag(indexed, "resolved")
    _poll_index(ddb, indexed, "resolved", ("item3",))

    got = _error(lambda: set_tag(indexed, ""))
    assert got == ("ValidationException", _INDEX_EXPECTED), (
        f"SET tag = '' on an item indexed by tag answered {got!r}, expected "
        f"{('ValidationException', _INDEX_EXPECTED)!r}"
    )
    stored = ddb.get_item(TableName=indexed, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**record, "tag": {"S": "resolved"}}, (
        f"after the refused update the item reads {stored!r}, expected tag still 'resolved'"
    )
    _poll_index(ddb, indexed, "resolved", ("item3",))

    # The documented way to take an item out of a sparse index is to remove the key attribute.
    ddb.update_item(TableName=indexed, Key=key, UpdateExpression="REMOVE tag")
    _poll_index(ddb, indexed, "resolved", ())
    after = ddb.get_item(TableName=indexed, Key=key, ConsistentRead=True)["Item"]
    want = {k: v for k, v in record.items() if k != "tag"}
    assert after == want, f"after REMOVE tag the item reads {after!r}, expected {want!r}"

    # Twin control: on a table with no index on tag the identical update is accepted and stored.
    set_tag(plain, "")
    twin = ddb.get_item(TableName=plain, Key=key, ConsistentRead=True)["Item"]
    assert twin == {**record, "tag": {"S": ""}}, (
        f"SET tag = '' on the unindexed table stored {twin!r}, expected tag ''"
    )


def _poll_index(ddb, name: str, value: str, want: tuple, timeout_s: float = 120.0) -> None:
    """Index entries are written asynchronously: poll the by-tag query until it holds exactly want."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        resp = ddb.query(TableName=name, IndexName="by-tag", KeyConditionExpression="tag = :v",
                         ExpressionAttributeValues={":v": {"S": value}})
        last = _ids(resp["Items"])
        if last == want:
            return
        time.sleep(2.0)
    raise AssertionError(f"index by-tag for {value!r} held {last!r} after {timeout_s}s, expected {want!r}")


# Seed: two items with an EMPTY `tag` string and a positive `ResolvedAt`, one tagged `active`
# with `ResolvedAt` 0. Every expected count is derived from these items.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The filter under test: empty tag and a positive ResolvedAt.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed: the ids the filter selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """Create an on-demand table with an `id` (S) hash key, optionally a GSI on tag."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbfrc-{label}-")
    extra = {}
    attrs = [{"AttributeName": "id", "AttributeType": "S"}]
    if gsi_on_tag:
        attrs.append({"AttributeName": "tag", "AttributeType": "S"})
        extra["GlobalSecondaryIndexes"] = [{
            "IndexName": "by-tag", "KeySchema": [{"AttributeName": "tag", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"}}]
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=attrs,
        BillingMode="PAY_PER_REQUEST",
        **extra,
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _seed(ctx, name: str, items=_SEED_ITEMS) -> None:
    """Write the items in one BatchWriteItem."""
    resp = ctx.client("dynamodb").batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": item}} for item in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )


def _scan(ddb, name: str, **kwargs) -> dict:
    """Every page of a strongly consistent Scan: the items plus the summed Count and ScannedCount.

    Paginated, because Count and ScannedCount are PER PAGE; strongly consistent, because an
    eventually consistent read straight after the seeding may legitimately come back short.
    """
    out = {"items": [], "count": 0, "scanned": 0, "pages": []}
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, ConsistentRead=True, **kwargs, **extra)
        out["items"].extend(page.get("Items", []))
        out["count"] += page["Count"]
        out["scanned"] += page["ScannedCount"]
        out["pages"].append((page["Count"], page["ScannedCount"], "Items" in page))
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


def _ids(items) -> tuple:
    return tuple(sorted(i["id"]["S"] for i in items))


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
