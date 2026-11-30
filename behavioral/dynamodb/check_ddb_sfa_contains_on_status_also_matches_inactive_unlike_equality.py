"""ddb-sfa-contains-on-status-also-matches-inactive-unlike-equality."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-contains-on-status-also-matches-inactive-unlike-equality"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """contains(status, 'active') is a substring test that also selects 'inactive'; equality is whole-value and selects only 'active'.

    A status tally built on contains or begins_with instead of `=` miscounts, and a partial value never equals.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "sub")
    _seed(ctx, name)
    names = {"#a": _ATTR}

    def ids(expr, value):
        return _ids(_scan(ddb, name, FilterExpression=expr, ExpressionAttributeNames=names,
                          ExpressionAttributeValues={":v": {"S": value}})["items"])

    def derive(test):
        return tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i and test(i[_ATTR]["S"])))

    cases = (
        ("#a = :v", "active", derive(lambda s: s == "active")),
        ("contains(#a, :v)", "active", derive(lambda s: "active" in s)),
        ("begins_with(#a, :v)", "activ", derive(lambda s: s.startswith("activ"))),
        ("#a = :v", "activ", derive(lambda s: s == "activ")),
    )
    sizes = [len(c[2]) for c in cases]
    assert sizes == [2, 3, 2, 0], f"the seed-derived expectations moved: {sizes!r}"
    for expr, value, want in cases:
        got = ids(expr, value)
        assert got == want, f"{expr} with {value!r} returned {got!r}, expected {want!r}"


# ===== inlined estate: seed =====
#: Six items under an `id` (S) + `timestamp` (N) key, of which exactly three carry the sparse
#: `status` attribute. Every expected set below is derived from these items.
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

#: The sparse attribute. A DynamoDB reserved word, so every expression aliases it.
_ATTR = "status"

#: Derived from the seed: the ids that carry the attribute, the ids that do not, and all ids.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """A tagged on-demand table keyed id (S) HASH + timestamp (N) RANGE, deleted at cleanup."""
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
    """Write the seed in one BatchWriteItem."""
    resp = ctx.client("dynamodb").batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": item}} for item in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )


def _scan(ddb, name: str, **kwargs) -> dict:
    """Every page of a strongly consistent Scan: the items plus the summed Count and ScannedCount."""
    out = {"items": [], "count": 0, "scanned": 0}
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, ConsistentRead=True, **kwargs, **extra)
        out["items"].extend(page["Items"])
        out["count"] += page["Count"]
        out["scanned"] += page["ScannedCount"]
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


def _ids(items) -> tuple:
    return tuple(sorted(i["id"]["S"] for i in items))


def _error(fn) -> tuple:
    """The (code, message) fn() raises; an AssertionError when it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
