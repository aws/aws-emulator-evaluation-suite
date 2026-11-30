"""ddb-sfa-null-typed-attribute-satisfies-attribute-exists."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-null-typed-attribute-satisfies-attribute-exists"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An attribute stored as NULL exists: attribute_exists returns it with the string-valued items,
    attribute_type NULL and = NULL select only it, and attribute_not_exists returns only the items without it.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "null")
    _seed(ctx, name)
    extra = {"id": {"S": "user-004"}, "timestamp": {"N": "1700000006"}, _ATTR: {"NULL": True}}
    ddb.put_item(TableName=name, Item=extra)
    names = {"#a": _ATTR}

    have = _ids(_scan(ddb, name, FilterExpression="attribute_exists(#a)",
                      ExpressionAttributeNames=names)["items"])
    assert have == tuple(sorted(_WITH + ("user-004",))), (
        f"attribute_exists returned {have!r}; a NULL-typed attribute exists, so user-004 belongs "
        f"beside {_WITH!r}"
    )
    typed = _ids(_scan(ddb, name, FilterExpression="attribute_type(#a, :t)",
                       ExpressionAttributeNames=names,
                       ExpressionAttributeValues={":t": {"S": "NULL"}})["items"])
    assert typed == ("user-004",), f"attribute_type NULL returned {typed!r}, expected ('user-004',)"
    equal_null = _ids(_scan(ddb, name, FilterExpression="#a = :n", ExpressionAttributeNames=names,
                            ExpressionAttributeValues={":n": {"NULL": True}})["items"])
    assert equal_null == ("user-004",), f"#a = NULL returned {equal_null!r}, expected ('user-004',)"
    lack = _ids(_scan(ddb, name, FilterExpression="attribute_not_exists(#a)",
                      ExpressionAttributeNames=names)["items"])
    assert lack == _WITHOUT, f"attribute_not_exists returned {lack!r}, expected {_WITHOUT!r}"


# ===== inlined estate: seed =====
# The items one BatchWriteItem writes before the assertions run.
# Every count below is derived from these bytes.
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

#: The filtered attribute. A DynamoDB reserved word, which is why every expression below aliases it.
_ATTR = "status"

#: Derived from the seed, never typed: the ids that carry the attribute and the ids that do not.
_WITH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR in i))
_WITHOUT = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if _ATTR not in i))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str) -> str:
    """A table under a unique name: id (S) HASH + timestamp (N) RANGE, on demand."""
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
    """Seed the table with one BatchWriteItem."""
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
