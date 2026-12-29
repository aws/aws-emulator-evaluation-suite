"""search-vectors-partition-key-condition-outside-top-level-equality-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-partition-key-condition-outside-top-level-equality-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_INDEX = "vi-tenant"
# pk -> (embedding, tenant, colour)
_ROWS = {
    "k1": ([1.0, 0.0, 0.0], "north", "red"),
    "k2": ([0.0, 1.0, 0.0], "north", "blue"),
    "k3": ([0.0, 0.0, 1.0], "north", "green"),
    "k4": ([1.0, 1.0, 0.0], "south", "red"),
}


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _numbers(values):
    return [{"N": str(v)} for v in values]


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the search to be refused, it returned {answer!r}")


def _await_ready(ddb, name: str, budget_s: float) -> None:
    """Poll until the table and its vector index report ACTIVE."""
    end = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        indexes = desc.get("VectorIndexes") or []
        if desc["TableStatus"] == "ACTIVE" and indexes and all(
            i.get("IndexStatus") == "ACTIVE" for i in indexes
        ):
            return
        if time.monotonic() > end:
            raise AssertionError(
                f"table {desc['TableStatus']!r}, vector indexes "
                f"{[(i.get('IndexName'), i.get('IndexStatus')) for i in indexes]!r}: not ACTIVE in time"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a vector index with a partition key, the key condition must be one top-level equality:
    placing it inside OR, using IN on it, or naming it twice is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchFilterReference.html
    """
    ddb = ctx.client("dynamodb")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    table = ctx.unique_name("sim2real-vshashpos-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "tenant", "AttributeType": "S"},
            {"AttributeName": "colour", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": 3,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [
                {"AttributeName": "tenant", "SearchSchemaElementType": "HASH"},
                {"AttributeName": "colour", "SearchSchemaElementType": "INLINE_FILTER"},
            ],
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    _await_ready(ddb, table, max(30.0, min(300.0, left - 120)))

    for pk, (vec, tenant, colour) in _ROWS.items():
        ddb.put_item(TableName=table, Item={
            "pk": {"S": pk}, "vec": {"L": _numbers(vec)},
            "tenant": {"S": tenant}, "colour": {"S": colour},
        })

    names = {"#t": "tenant", "#c": "colour"}
    values = {":t": {"S": "north"}, ":r": {"S": "red"}, ":g": {"S": "green"}}

    def search(expr: str, vals: dict):
        used_names = {k: v for k, v in names.items() if k in expr}
        return ddb.search_vectors(
            TableName=table, IndexName=_INDEX, TopK=10, SearchVector=_numbers([0.5, 0.5, 0.5]),
            SearchConditionExpression=expr, ExpressionAttributeNames=used_names,
            ExpressionAttributeValues=vals,
        )

    accepted = "#t = :t AND (#c = :r OR #c = :g)"
    want = {"k1", "k3"}
    end = time.monotonic() + 120.0
    while True:
        got = {r["Item"]["pk"]["S"] for r in search(accepted, values)["SearchResults"]}
        if got == want or time.monotonic() > end:
            break
        time.sleep(1.5)
    assert got == want, f"{accepted!r} returned {sorted(got)!r}, expected {sorted(want)!r}"

    placement = (
        "ValidationException",
        "SearchConditionExpression must use = on the HASH attribute, not inside OR or NOT; "
        "HASH attribute: tenant",
    )
    inside_or = _refusal(lambda: search("#t = :t OR #c = :r", {":t": values[":t"], ":r": values[":r"]}))
    assert inside_or == placement, f"the key condition inside OR was refused with {inside_or!r}"

    in_on_key = _refusal(lambda: search("#t IN (:t) AND #c = :r", {":t": values[":t"], ":r": values[":r"]}))
    assert in_on_key == placement, f"IN on the partition key was refused with {in_on_key!r}"

    twice = _refusal(lambda: search("#t = :t AND #t = :u", {":t": values[":t"], ":u": {"S": "south"}}))
    assert twice == (
        "ValidationException",
        "SearchConditionExpression must contain only one condition on the HASH attribute; "
        "to search more than one HASH value, make one SearchVectors call for each value",
    ), f"two conditions on the partition key were refused with {twice!r}"

    single = {r["Item"]["pk"]["S"] for r in search("#t = :t AND #c = :r",
                                                   {":t": values[":t"], ":r": values[":r"]})["SearchResults"]}
    assert single == {"k1"}, f"the top-level key equality with one filter returned {sorted(single)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
