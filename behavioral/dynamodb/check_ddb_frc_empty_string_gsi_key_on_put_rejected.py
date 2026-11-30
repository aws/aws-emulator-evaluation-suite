"""ddb-frc-empty-string-gsi-key-on-put-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-frc-empty-string-gsi-key-on-put-rejected"
GROUP = "item-validation"
SERVICES = ["dynamodb"]


_INDEX_EXPECTED = (
    "One or more parameter values are not valid. A value specified for a secondary index key is "
    "not supported. The AttributeValue for a key attribute cannot contain an empty string value. "
    "IndexName: by-tag, IndexKey: tag"
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutItem of an item whose GSI key is an empty string is refused ValidationException with the
    exact message, lands in neither the base table nor the (eventually consistent) index, and the
    identical id then succeeds once the key attribute is non-empty.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "gsi", gsi_on_tag=True)
    ddb.put_item(TableName=name, Item=_SEED_ITEMS[2])
    got = _error(lambda: ddb.put_item(TableName=name, Item=_SEED_ITEMS[0]))
    assert got == ("ValidationException", _INDEX_EXPECTED), (
        f"PutItem of an empty GSI key answered {got!r}, expected "
        f"{('ValidationException', _INDEX_EXPECTED)!r}"
    )
    held = _ids(_scan(ddb, name)["items"])
    assert held == ("item3",), f"the base table holds {held!r}, expected only the control ('item3',)"
    got_ids = _index_ids_until(ctx, ddb, name, "active", ("item3",))
    assert got_ids == ("item3",), f"the index answered {got_ids!r} for tag 'active'"

    fixed = {**_SEED_ITEMS[0], "tag": {"S": "resolved"}}
    ddb.put_item(TableName=name, Item=fixed)
    held = _ids(_scan(ddb, name)["items"])
    assert held == ("item1", "item3"), (
        f"after the identical id succeeds with a non-empty tag the table holds {held!r}, "
        f"expected ('item1', 'item3')"
    )
    got_ids = _index_ids_until(ctx, ddb, name, "resolved", ("item1",))
    assert got_ids == ("item1",), f"the index answered {got_ids!r} for tag 'resolved'"


# A GSI is read eventually consistent only: a write reaches it "within a fraction of a second, under
# normal conditions" (DynamoDB GSI docs), so the index is re-queried every 1 s for up to this long.
_INDEX_PROPAGATION_CAP_S = 30.0


def _index_ids_until(ctx, ddb, name: str, tag: str, want: tuple) -> tuple:
    """The ids the by-tag index returns for tag, re-queried until they equal want or the cap ends."""
    left = ctx.time_left()
    deadline = time.monotonic() + (_INDEX_PROPAGATION_CAP_S if left is None
                                   else max(1.0, min(_INDEX_PROPAGATION_CAP_S, left - 10.0)))
    while True:
        q = ddb.query(TableName=name, IndexName="by-tag", KeyConditionExpression="tag = :t",
                      ExpressionAttributeValues={":t": {"S": tag}})
        got = _ids(q["Items"])
        if got == want or time.monotonic() >= deadline:
            return got
        time.sleep(1.0)


# Seed: two items with an EMPTY `tag` string and a positive `ResolvedAt`, one tagged `active`
# with `ResolvedAt` 0. Every expected count is derived from these items.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)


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
