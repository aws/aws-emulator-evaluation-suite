"""ddb-sfa-attribute-exists-scan-returns-only-items-carrying-the-attribute."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-attribute-exists-scan-returns-only-items-carrying-the-attribute"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Scan with attribute_exists(#a) returns exactly the three items carrying the attribute (2
    active, 1 inactive) while ScannedCount counts all six: the filter applies after the read.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "exists")
    _seed(ctx, name)

    got = _scan(ddb, name, FilterExpression="attribute_exists(#a)",
                ExpressionAttributeNames={"#a": _ATTR})
    assert _ids(got["items"]) == _WITH, (
        f"attribute_exists({_ATTR}) returned {_ids(got['items'])!r}, expected exactly {_WITH!r}"
    )
    assert got["count"] == len(_WITH), f"Count is {got['count']!r}, expected {len(_WITH)}"
    assert got["scanned"] == len(_ALL), (
        f"ScannedCount is {got['scanned']!r}, expected {len(_ALL)}: the filter is applied AFTER "
        f"every item is read"
    )
    tally: dict = {}
    for item in got["items"]:
        assert list(item[_ATTR]) == ["S"], f"{item['id']!r} carries {item[_ATTR]!r}, expected an S"
        tally[item[_ATTR]["S"]] = tally.get(item[_ATTR]["S"], 0) + 1
    want: dict = {}
    for item in _SEED_ITEMS:
        if _ATTR in item:
            want[item[_ATTR]["S"]] = want.get(item[_ATTR]["S"], 0) + 1
    assert tally == want == {"active": 2, "inactive": 1}, (
        f"the returned items tally {tally!r}, the seed tallies {want!r}; expected 2 active and 1 "
        f"inactive"
    )


# Six items under an `id` (S) + `timestamp` (N) key; exactly three carry the sparse `status`
# attribute. Every expected count is derived from these items.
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

#: A DynamoDB reserved word, which is why every expression aliases it.
_ATTR = "status"

#: The ids that carry the attribute and the ids that do not, derived from the seed.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """An on-demand table keyed id (S) HASH + timestamp (N) RANGE."""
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
    """Write the seed items in one BatchWriteItem."""
    resp = ctx.client("dynamodb").batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": item}} for item in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )


def _scan(ddb, name: str, **kwargs) -> dict:
    """Every page of a strongly consistent Scan: the items plus the summed Count and ScannedCount.

    Count and ScannedCount are per page; an eventually consistent read right after seeding may be short.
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
