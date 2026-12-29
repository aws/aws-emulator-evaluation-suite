"""search-vectors-inline-filter-missing-attribute-matches-inequality-and-not."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-inline-filter-missing-attribute-matches-inequality-and-not"
GROUP = "vector"
SERVICES = ["dynamodb"]

_INDEX = "catalog-vec"
_ORIGIN = [0.0, 0.0, 1.0]
# pk -> (brand or None for an item that lacks it, vector)
_ITEMS = {
    "item-a": ("acme", [0.1, 0.0, 1.0]),
    "item-b": ("bravo", [0.2, 0.0, 1.0]),
    "item-c": ("cirque", [0.3, 0.0, 1.0]),
    "item-d": (None, [0.4, 0.0, 1.0]),
}


def _numbers(values: list[float]) -> list[dict]:
    return [{"N": repr(v)} for v in values]


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 60.0)))


def _settled(table: dict) -> bool:
    indexes = table.get("VectorIndexes") or []
    return table["TableStatus"] == "ACTIVE" and bool(indexes) and all(
        i.get("IndexStatus") == "ACTIVE" for i in indexes
    )


def _drop_table(ctx, ddb, name: str):
    """Delete ``name`` once its vector index has stopped building, then wait until it is gone."""

    def undo() -> None:
        end = _deadline(ctx, 300.0)
        while True:
            try:
                table = ddb.describe_table(TableName=name)["Table"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if _settled(table):
                break
            if time.monotonic() > end:
                raise AssertionError(f"table {name} never settled before delete: {table!r}")
            time.sleep(2)
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    return undo


def _hits(ddb, table: str, expression: str | None = None, values: dict | None = None) -> set:
    kwargs = {"TableName": table, "IndexName": _INDEX, "TopK": 10,
              "SearchVector": _numbers(_ORIGIN)}
    if expression is not None:
        kwargs["SearchConditionExpression"] = expression
        kwargs["ExpressionAttributeNames"] = {"#b": "brand"}
        if values:
            kwargs["ExpressionAttributeValues"] = values
    return {r["Item"]["pk"]["S"] for r in ddb.search_vectors(**kwargs)["SearchResults"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """In SearchVectors, = and IN skip an item lacking the INLINE_FILTER attribute while <> and NOT
    match it, attribute_exists excludes it, and OR joins two filter conditions.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchFilterReference.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbvec-missing-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "brand", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": len(_ORIGIN),
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [{"AttributeName": "brand", "SearchSchemaElementType": "INLINE_FILTER"}],
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ctx, ddb, table))

    end = _deadline(ctx, 600.0)
    desc = ddb.describe_table(TableName=table)["Table"]
    while not _settled(desc):
        assert time.monotonic() < end, f"the vector table never became ACTIVE: {desc!r}"
        time.sleep(2)
        desc = ddb.describe_table(TableName=table)["Table"]

    for pk, (brand, vec) in _ITEMS.items():
        item = {"pk": {"S": pk}, "vec": {"L": _numbers(vec)}}
        if brand is not None:
            item["brand"] = {"S": brand}
        ddb.put_item(TableName=table, Item=item)

    # Items reach the index asynchronously; poll until every one is searchable.
    end = _deadline(ctx, 120.0)
    seen = _hits(ddb, table)
    while seen != set(_ITEMS):
        assert time.monotonic() < end, f"the unfiltered search never returned all items: {seen!r}"
        time.sleep(2)
        seen = _hits(ddb, table)

    acme = {":x": {"S": "acme"}}
    cases = [
        ("#b = :x", acme, {"item-a"}),
        ("#b <> :x", acme, {"item-b", "item-c", "item-d"}),
        ("NOT (#b = :x)", acme, {"item-b", "item-c", "item-d"}),
        ("#b <> :x AND attribute_exists(#b)", acme, {"item-b", "item-c"}),
        ("attribute_not_exists(#b)", None, {"item-d"}),
        ("#b IN (:x, :y)", {**acme, ":y": {"S": "bravo"}}, {"item-a", "item-b"}),
        ("#b = :x OR #b = :z", {**acme, ":z": {"S": "cirque"}}, {"item-a", "item-c"}),
    ]
    got = {expr: _hits(ddb, table, expr, values) for expr, values, _ in cases}
    wrong = {
        expr: {"got": sorted(got[expr]), "want": sorted(want)}
        for expr, _, want in cases if got[expr] != want
    }
    assert not wrong, f"these conditions selected the wrong items: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
