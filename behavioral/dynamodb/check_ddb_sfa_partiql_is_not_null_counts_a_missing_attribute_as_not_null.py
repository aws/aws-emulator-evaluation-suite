"""ddb-sfa-partiql-is-not-null-counts-a-missing-attribute-as-not-null."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-partiql-is-not-null-counts-a-missing-attribute-as-not-null"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PartiQL's IS NULL selects only the NULL-typed item; IS NOT NULL selects every other item,
    including ones that are missing the attribute entirely -- a missing attribute is not the same
    value as an explicit NULL.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "pqnull")
    _seed(ctx, name)
    ddb.put_item(TableName=name, Item={"id": {"S": "user-004"}, "timestamp": {"N": "1700000006"},
                                       _ATTR: {"NULL": True}})

    def pq(where: str) -> tuple:
        items, token = [], None
        while True:
            extra = {"NextToken": token} if token else {}
            page = ddb.execute_statement(Statement=f'SELECT * FROM "{name}" WHERE {where}',
                                         ConsistentRead=True, **extra)
            items.extend(page["Items"])
            token = page.get("NextToken")
            if not token:
                return _ids(items)

    is_null = pq('"status" IS NULL')
    not_null = pq('"status" IS NOT NULL')
    not_missing = pq('"status" IS NOT MISSING')
    assert is_null == ("user-004",), (
        f"IS NULL returned {is_null!r}, expected only the NULL-typed ('user-004',) -- a MISSING "
        f"attribute is not NULL"
    )
    assert not_null == _ALL, (
        f"IS NOT NULL returned {not_null!r}, expected every seeded item {_ALL!r}: the three "
        f"missing the attribute count as NOT NULL"
    )
    assert not_missing == tuple(sorted(_WITH + ("user-004",))), (
        f"IS NOT MISSING returned {not_missing!r}, expected {tuple(sorted(_WITH + ('user-004',)))!r}"
    )


# Six items under an `id` (S) + `timestamp` (N) key, of which exactly three carry the sparse
# `status` attribute. Every count below is derived from these items, never typed separately.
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

#: The attribute every filter below tests. A DynamoDB reserved word, which is
#: why every expression below aliases it.
_ATTR = "status"

#: Derived from the seed, never typed: the ids that carry the attribute and the ids that do not.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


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
