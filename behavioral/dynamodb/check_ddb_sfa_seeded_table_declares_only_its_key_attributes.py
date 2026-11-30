"""ddb-sfa-seeded-table-declares-only-its-key-attributes."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-seeded-table-declares-only-its-key-attributes"
GROUP = "representation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table holding items with five sparse non-key attributes still declares only its two key attributes.

    Writing `status`, `category`, `score`, `name` and `email` never widens AttributeDefinitions
    or changes the sort key's N type, which is what makes a sparse attribute filterable only by a Scan.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "schema")
    _seed(ctx, name)

    stored = _scan(ddb, name)
    seen = sorted({k for item in stored["items"] for k in item})
    want = sorted({k for item in _SEED_ITEMS for k in item})
    assert len(stored["items"]) == len(_SEED_ITEMS) and seen == want, (
        f"the seeded table holds {len(stored['items'])!r} items carrying {seen!r}, expected "
        f"{len(_SEED_ITEMS)} items carrying {want!r}"
    )

    desc = ddb.describe_table(TableName=name)["Table"]
    assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"},
                                 {"AttributeName": "timestamp", "KeyType": "RANGE"}], (
        f"KeySchema is {desc['KeySchema']!r}, expected id HASH + timestamp RANGE"
    )
    defs = sorted((d["AttributeName"], d["AttributeType"]) for d in desc["AttributeDefinitions"])
    assert defs == [("id", "S"), ("timestamp", "N")], (
        f"AttributeDefinitions is {defs!r}, expected only the two key attributes -- writing "
        f"non-key attributes must never add a definition"
    )
    assert desc.get("BillingModeSummary", {}).get("BillingMode") == "PAY_PER_REQUEST", (
        f"BillingModeSummary is {desc.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
    )
    tput = desc["ProvisionedThroughput"]
    assert (tput["ReadCapacityUnits"], tput["WriteCapacityUnits"]) == (0, 0), (
        f"an on-demand table reports ProvisionedThroughput {tput!r}, expected 0 read / 0 write"
    )
    absent = [k for k in ("GlobalSecondaryIndexes", "LocalSecondaryIndexes", "StreamSpecification")
              if k in desc]
    assert absent == [], (
        f"DescribeTable carries {absent!r} for a table that declared none of them; an omission "
        f"must stay an omission"
    )


# ===== inlined estate: seed =====
# The seed, written in a single BatchWriteItem: six
# items under an `id` (S) + `timestamp` (N) key, of which exactly three carry the sparse `status`
# attribute the task filters on. Every count below is derived from these bytes, so changing an item
# would silently weaken the assertions.
_SEED_ITEMS = (
    {"id": {"S": "user-001"}, "timestamp": {"N": "1700000000"}, "status": {"S": "active"},
     "category": {"S": "premium"}, "score": {"N": "95"}, "name": {"S": "John Doe"},
     "email": {"S": "john@example.com"}},
    {"id": {"S": "user-002"}, "timestamp": {"N": "1700000001"}, "status": {"S": "inactive"},
     "category": {"S": "basic"}, "score": {"N": "67"}, "name": {"S": "Jane Smith"},
     "email": {"S": "jane@example.com"}},
    {"id": {"S": "user-003"}, "timestamp": {"N": "1700000002"}, "status": {"S": "active"},
     "category": {"S": "premium"}, "score": {"N": "88"}, "name": {"S": "Bob Wilson"},
     "email": {"S": "bob@example.com"}},
    {"id": {"S": "website-001"}, "timestamp": {"N": "1700000003"}, "category": {"S": "websites"},
     "score": {"N": "70"}, "name": {"S": "website1.com"}},
    {"id": {"S": "website-002"}, "timestamp": {"N": "1700000004"}, "category": {"S": "websites"},
     "score": {"N": "50"}, "name": {"S": "website2.com"}},
    {"id": {"S": "website-003"}, "timestamp": {"N": "1700000005"}, "category": {"S": "websites"},
     "score": {"N": "72"}, "name": {"S": "website3.com"}},
)


def _make_table(ctx, label: str) -> str:
    """The table under a minted name: id (S) HASH + timestamp (N) RANGE, on demand."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbsfa-{label}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _seed(ctx, name: str, items=_SEED_ITEMS) -> None:
    """Seeds the table with ONE BatchWriteItem."""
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
        out["pages"].append((page["Count"], page["ScannedCount"]))
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
