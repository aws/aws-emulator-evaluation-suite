"""ddb-sfa-bare-reserved-sort-key-timestamp-in-key-condition-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-bare-reserved-sort-key-timestamp-in-key-condition-rejected"
GROUP = "filter-expression-validation"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Query naming the reserved sort key `timestamp` bare in its KeyConditionExpression is refused ValidationException.

    The key condition is validated against the reserved-word list like any expression; the aliased identical query answers.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "kc")
    _seed(ctx, name)
    user = "user-002"
    vals = {":id": {"S": user}, ":t": {"N": "1700000000"}}
    want = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                        if i["id"]["S"] == user and _ATTR in i and int(i["timestamp"]["N"]) >= 1700000000))
    assert want == (user,), f"the seed-derived expectation moved: {want!r}"

    def aliased():
        return ddb.query(TableName=name, ConsistentRead=True,
                         KeyConditionExpression="id = :id AND #ts >= :t",
                         FilterExpression="attribute_exists(#a)",
                         ExpressionAttributeNames={"#ts": "timestamp", "#a": _ATTR},
                         ExpressionAttributeValues=vals)

    good = aliased()
    assert _ids(good["Items"]) == want, f"the aliased control query returned {_ids(good['Items'])!r}, expected {want!r}"

    got = _error(lambda: ddb.query(TableName=name, ConsistentRead=True,
                                   KeyConditionExpression="id = :id AND timestamp >= :t",
                                   FilterExpression="attribute_exists(#a)",
                                   ExpressionAttributeNames={"#a": _ATTR},
                                   ExpressionAttributeValues=vals))
    expected = ("ValidationException",
                "Invalid KeyConditionExpression: Attribute name is a reserved keyword; reserved keyword: timestamp")
    assert got == expected, f"the bare reserved sort key was answered {got!r}, expected {expected!r}"

    again = aliased()
    assert (_ids(again["Items"]), again["ScannedCount"]) == (want, 1), (
        f"after the refusal the aliased query returned {_ids(again['Items'])!r} over "
        f"{again['ScannedCount']!r} examined items, expected {want!r} over 1"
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
