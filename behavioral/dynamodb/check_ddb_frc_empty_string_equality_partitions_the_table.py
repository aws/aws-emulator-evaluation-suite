"""ddb-frc-empty-string-equality-partitions-the-table."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-empty-string-equality-partitions-the-table"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """tag = '' and tag <> '' split the three items 2/1 with no overlap, and IN with '' agrees with =.

    The partition property (disjoint, covering) is what makes this discriminating against a stub
    that treats the empty string as absent, or returns everything regardless of the filter.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "eq")
    _seed(ctx, name)
    eq = _scan(ddb, name, FilterExpression="tag = :e", ExpressionAttributeValues={":e": {"S": ""}})
    ne = _scan(ddb, name, FilterExpression="tag <> :e", ExpressionAttributeValues={":e": {"S": ""}})
    inn = _scan(ddb, name, FilterExpression="tag IN (:e, :x)",
                ExpressionAttributeValues={":e": {"S": ""}, ":x": {"S": "absent-value"}})
    want_eq = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["tag"]["S"] == ""))
    assert _ids(eq["items"]) == want_eq == ("item1", "item2"), (
        f"tag = '' returned {_ids(eq['items'])!r}, expected {want_eq!r}"
    )
    assert _ids(ne["items"]) == ("item3",), f"tag <> '' returned {_ids(ne['items'])!r}, expected ('item3',)"
    assert set(_ids(eq["items"])).isdisjoint(_ids(ne["items"])), "= and <> overlapped"
    assert tuple(sorted(_ids(eq["items"]) + _ids(ne["items"]))) == _ALL, (
        f"= and <> together cover {sorted(_ids(eq['items']) + _ids(ne['items']))!r}, expected {_ALL!r}"
    )
    assert _ids(inn["items"]) == want_eq, (
        f"tag IN ('', 'absent-value') returned {_ids(inn['items'])!r}, expected {want_eq!r}"
    )


# Seed: three items under an `id` (S) hash key, two with an EMPTY `tag` string and a positive
# `ResolvedAt`, one tagged `active` with `ResolvedAt` 0. Every count below is derived from these
# items.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: Derived from the seed, never typed: every id in the table.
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
