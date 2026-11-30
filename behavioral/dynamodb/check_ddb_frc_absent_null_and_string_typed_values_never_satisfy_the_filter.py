"""ddb-frc-absent-null-and-string-typed-values-never-satisfy-the-filter."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-absent-null-and-string-typed-values-never-satisfy-the-filter"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Items with no tag, a NULL tag, or a string-typed ResolvedAt are scanned (ScannedCount 6) but
    never match tag = '' AND ResolvedAt > 0; tag <> '' does match the missing and NULL tags.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "abs")
    near = (
        {"id": {"S": "near-absent"}, "ResolvedAt": {"N": "5"}},
        {"id": {"S": "near-null"}, "tag": {"NULL": True}, "ResolvedAt": {"N": "5"}},
        {"id": {"S": "near-string"}, "tag": {"S": ""}, "ResolvedAt": {"S": "1640995200"}},
    )
    _seed(ctx, name, _SEED_ITEMS + near)
    res = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES)
    assert res["scanned"] == len(_SEED_ITEMS) + len(near), (
        f"ScannedCount is {res['scanned']!r}, expected {len(_SEED_ITEMS) + len(near)}"
    )
    assert _ids(res["items"]) == _MATCH, (
        f"the predicate returned {_ids(res['items'])!r} over the near-miss items, expected only {_MATCH!r}"
    )
    ne = _scan(ddb, name, FilterExpression="tag <> :e", ExpressionAttributeValues={":e": {"S": ""}})
    assert _ids(ne["items"]) == ("item3", "near-absent", "near-null"), (
        f"tag <> '' returned {_ids(ne['items'])!r}; a missing or NULL tag is not equal to ''"
    )


# Seed: two items with an EMPTY `tag` string and a positive `ResolvedAt`, one tagged `active`
# with `ResolvedAt` 0. Every expected count is derived from these items.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The filter under test: empty tag and a positive ResolvedAt.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed: the ids the filter selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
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
