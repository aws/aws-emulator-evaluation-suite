"""ddb-frc-seeded-table-declares-only-its-hash-key."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-seeded-table-declares-only-its-hash-key"
GROUP = "representation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table seeded with `tag` and `ResolvedAt` item attributes still declares only its id HASH key.

    Writing those non-key attributes must never widen AttributeDefinitions or fill in an
    index, stream or restore block DescribeTable never declared.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "cfg")
    _seed(ctx, name)
    stored = _scan(ddb, name)
    seen = sorted({k for item in stored["items"] for k in item})
    want = sorted({k for item in _SEED_ITEMS for k in item})
    assert len(stored["items"]) == len(_SEED_ITEMS) and seen == want, (
        f"the seeded table holds {len(stored['items'])!r} items carrying {seen!r}, expected "
        f"{len(_SEED_ITEMS)} items carrying {want!r}"
    )
    desc = ddb.describe_table(TableName=name)["Table"]
    assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"}], (
        f"KeySchema is {desc['KeySchema']!r}, expected the single id HASH key"
    )
    assert desc["AttributeDefinitions"] == [{"AttributeName": "id", "AttributeType": "S"}], (
        f"AttributeDefinitions is {desc['AttributeDefinitions']!r}; after seeding items carrying tag "
        f"and ResolvedAt only the declared key attribute may be listed"
    )
    assert desc.get("BillingModeSummary", {}).get("BillingMode") == "PAY_PER_REQUEST", (
        f"BillingModeSummary is {desc.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
    )
    assert desc["TableStatus"] == "ACTIVE", f"TableStatus is {desc['TableStatus']!r}, expected ACTIVE"
    assert desc.get("DeletionProtectionEnabled") is False, (
        f"DeletionProtectionEnabled is {desc.get('DeletionProtectionEnabled')!r}, expected the default False"
    )
    present = sorted(k for k in ("GlobalSecondaryIndexes", "LocalSecondaryIndexes", "StreamSpecification",
                                 "LatestStreamArn", "SSEDescription", "RestoreSummary") if k in desc)
    assert present == [], f"DescribeTable reports undeclared blocks {present!r}"


# One BatchWriteItem's worth of seed rows: three items under an `id` (S) hash key, two with an
# EMPTY `tag` string and a positive `ResolvedAt`, one tagged `active` with `ResolvedAt` 0. Every
# count below is derived from these bytes.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The predicate a filtered-count query applies: an empty tag and a positive ResolvedAt.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed, never typed: the ids the filter selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """The table's shape under a minted name: id (S) HASH, on demand."""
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
    """One BatchWriteItem of the seed rows."""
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
