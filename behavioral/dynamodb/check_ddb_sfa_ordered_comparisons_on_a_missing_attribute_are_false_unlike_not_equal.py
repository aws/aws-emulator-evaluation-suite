"""ddb-sfa-ordered-comparisons-on-a-missing-attribute-are-false-unlike-not-equal."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-ordered-comparisons-on-a-missing-attribute-are-false-unlike-not-equal"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`#a < :v OR #a > :v` is false for items lacking the attribute, so it is not `<>`, and NOT over it selects them.

    A caller rewriting "not active" as a range test gets a different set over a sparse attribute.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "ord")
    _seed(ctx, name)
    names = {"#a": _ATTR}
    vals = {":v": {"S": "active"}}

    def ids(expr):
        return _ids(_scan(ddb, name, FilterExpression=expr, ExpressionAttributeNames=names,
                          ExpressionAttributeValues=vals)["items"])

    other = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i and i[_ATTR]["S"] != "active"))
    active = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i and i[_ATTR]["S"] == "active"))
    assert (other, len(active), len(_WITHOUT)) == (("user-002",), 2, 3), (
        f"the seed-derived expectations moved: {other!r} {active!r} {_WITHOUT!r}"
    )

    ranged = ids("#a < :v OR #a > :v")
    assert ranged == other, (
        f"#a < 'active' OR #a > 'active' returned {ranged!r}, expected only {other!r}: an ordered "
        f"comparison against a missing attribute is false"
    )
    ne = ids("#a <> :v")
    assert ne == tuple(sorted(other + _WITHOUT)), (
        f"#a <> 'active' returned {ne!r}, expected {tuple(sorted(other + _WITHOUT))!r}"
    )
    negated = ids("NOT (#a < :v OR #a > :v)")
    assert negated == tuple(sorted(active + _WITHOUT)), (
        f"NOT (#a < 'active' OR #a > 'active') returned {negated!r}, expected the active items "
        f"plus every item missing the attribute: {tuple(sorted(active + _WITHOUT))!r}"
    )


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
