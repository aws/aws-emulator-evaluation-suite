"""search-vectors-number-inline-filter-range-and-between-inclusive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-number-inline-filter-range-and-between-inclusive"
GROUP = "vector"
SERVICES = ["dynamodb"]

_INDEX = "price-vec"
_QUERY = [1.0, 1.0]
_PRICES = {"sku-10": 10, "sku-20": 20, "sku-30": 30, "sku-40": 40}


def _numbers(values: list[float]) -> list[dict]:
    return [{"N": repr(v)} for v in values]


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 60.0)))


def _ready(table: dict) -> bool:
    indexes = table.get("VectorIndexes") or []
    return table["TableStatus"] == "ACTIVE" and bool(indexes) and all(
        i.get("IndexStatus") == "ACTIVE" for i in indexes
    )


def _remove_table(ctx, ddb, name: str):
    """Wait for the vector index to finish building, delete ``name``, and wait for it to go."""

    def undo() -> None:
        end = _deadline(ctx, 300.0)
        while True:
            try:
                table = ddb.describe_table(TableName=name)["Table"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if _ready(table):
                break
            if time.monotonic() > end:
                raise AssertionError(f"table {name} still building before delete: {table!r}")
            time.sleep(2)
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    return undo


def _search(ddb, table: str, expression: str | None = None, bounds: dict | None = None) -> set:
    kwargs = {"TableName": table, "IndexName": _INDEX, "TopK": 10,
              "SearchVector": _numbers(_QUERY)}
    if expression is not None:
        kwargs["SearchConditionExpression"] = expression
        kwargs["ExpressionAttributeNames"] = {"#p": "price"}
        kwargs["ExpressionAttributeValues"] = {k: {"N": str(v)} for k, v in bounds.items()}
    return {r["Item"]["sku"]["S"] for r in ddb.search_vectors(**kwargs)["SearchResults"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """SearchVectors filters a Number INLINE_FILTER with <, <=, > and >=, and with BETWEEN, which
    includes both bounds and with equal bounds matches the one value.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchFilterReference.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbvec-range-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "price", "AttributeType": "N"},
        ],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "embedding"},
            "Dimensions": len(_QUERY),
            "DistanceFunction": "DOT_PRODUCT",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [{"AttributeName": "price", "SearchSchemaElementType": "INLINE_FILTER"}],
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remove_table(ctx, ddb, table))

    end = _deadline(ctx, 600.0)
    desc = ddb.describe_table(TableName=table)["Table"]
    while not _ready(desc):
        assert time.monotonic() < end, f"the vector table never became ACTIVE: {desc!r}"
        time.sleep(2)
        desc = ddb.describe_table(TableName=table)["Table"]

    for sku, price in _PRICES.items():
        ddb.put_item(TableName=table, Item={
            "sku": {"S": sku}, "price": {"N": str(price)},
            "embedding": {"L": _numbers([price / 10.0, 1.0])},
        })

    end = _deadline(ctx, 120.0)
    seen = _search(ddb, table)
    while seen != set(_PRICES):
        assert time.monotonic() < end, f"the unfiltered search never returned every sku: {seen!r}"
        time.sleep(2)
        seen = _search(ddb, table)

    def priced(test) -> set:
        return {sku for sku, price in _PRICES.items() if test(price)}

    cases = [
        ("#p > :a", {":a": 20}, priced(lambda p: p > 20)),
        ("#p >= :a", {":a": 20}, priced(lambda p: p >= 20)),
        ("#p < :a", {":a": 30}, priced(lambda p: p < 30)),
        ("#p <= :a", {":a": 30}, priced(lambda p: p <= 30)),
        ("#p BETWEEN :a AND :b", {":a": 20, ":b": 30}, priced(lambda p: 20 <= p <= 30)),
        ("#p BETWEEN :a AND :b", {":a": 40, ":b": 40}, priced(lambda p: p == 40)),
    ]
    wrong = {}
    for expr, bounds, want in cases:
        got = _search(ddb, table, expr, bounds)
        if got != want:
            wrong[f"{expr} {bounds}"] = {"got": sorted(got), "want": sorted(want)}
    assert not wrong, f"these Number conditions selected the wrong skus: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
