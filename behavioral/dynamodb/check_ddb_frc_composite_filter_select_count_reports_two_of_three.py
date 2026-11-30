"""ddb-frc-composite-filter-select-count-reports-two-of-three."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-composite-filter-select-count-reports-two-of-three"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Select=COUNT scan with a composite AND filter reports Count 2 over ScannedCount 3 and
    carries no Items key on any page, matching what the same filter returns from a full scan.
    Count and ScannedCount are evaluated per item after the read, not echoed from one envelope.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "cnt")
    _seed(ctx, name)
    res = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES, Select="COUNT")
    assert res["count"] == len(_MATCH) == 2, (
        f"Count is {res['count']!r}, expected {len(_MATCH)} (the items {_MATCH!r})"
    )
    assert res["scanned"] == len(_SEED_ITEMS), (
        f"ScannedCount is {res['scanned']!r}, expected all {len(_SEED_ITEMS)} items examined"
    )
    assert [p[2] for p in res["pages"]] == [False] * len(res["pages"]), (
        f"a Select=COUNT page carried an Items key: pages {res['pages']!r}"
    )
    full = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES)
    assert _ids(full["items"]) == _MATCH, (
        f"the same filter without Select=COUNT returned {_ids(full['items'])!r}, expected {_MATCH!r}"
    )


# Three items under an `id` (S) hash key: two with an EMPTY `tag` string and a positive
# `ResolvedAt`, one tagged `active` with `ResolvedAt` 0. Every count below is derived from these
# bytes.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The predicate under test: an empty-tag equality ANDed with a positive-ResolvedAt comparison.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed, never typed: the ids the task's predicate selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """The table under a minted name: id (S) HASH, on demand."""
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
