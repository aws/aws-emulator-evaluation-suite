"""ddb-sfa-attribute-type-splits-the-attribute-exists-set-by-type."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-attribute-type-splits-the-attribute-exists-set-by-type"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(#a, S) and attribute_type(#a, N) split a mixed-type attribute's exists set exactly.

    A sparse attribute in a schemaless table can hold a different type on each item; the type
    function must read the stored type tag, not infer it from the value or from another item.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "type")
    _seed(ctx, name)
    # A seventh item, distinct in type from the six below: status stored as the number 1.
    ddb.put_item(TableName=name, Item={"id": {"S": "user-006"}, "timestamp": {"N": "1700000008"},
                                       _ATTR: {"N": "1"}})
    names = {"#a": _ATTR}

    def typed(t: str) -> tuple:
        return _ids(_scan(ddb, name, FilterExpression="attribute_type(#a, :t)",
                          ExpressionAttributeNames=names,
                          ExpressionAttributeValues={":t": {"S": t}})["items"])

    have = _ids(_scan(ddb, name, FilterExpression="attribute_exists(#a)",
                      ExpressionAttributeNames=names)["items"])
    strings, numbers = typed("S"), typed("N")
    assert have == tuple(sorted(_WITH + ("user-006",))), (
        f"attribute_exists returned {have!r}, expected {tuple(sorted(_WITH + ('user-006',)))!r}"
    )
    assert strings == _WITH, f"attribute_type S returned {strings!r}, expected {_WITH!r}"
    assert numbers == ("user-006",), f"attribute_type N returned {numbers!r}, expected ('user-006',)"
    assert tuple(sorted(strings + numbers)) == have, (
        f"the S slice {strings!r} and the N slice {numbers!r} do not reassemble {have!r}"
    )


# Six items under an `id` (S) + `timestamp` (N) key, of which exactly three carry the sparse
# `status` attribute under test. Every count below is derived from these bytes, so a re-typed
# copy would silently weaken the assertions.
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

#: The attribute under test. A DynamoDB reserved word, which is why every expression below
#: aliases it.
_ATTR = "status"

#: Derived from the seed, never typed: the ids that carry the attribute and the ids that do not.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """A table with id (S) HASH + timestamp (N) RANGE, under a minted name, on demand."""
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
    """One BatchWriteItem that seeds the table with the fixed item set."""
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
