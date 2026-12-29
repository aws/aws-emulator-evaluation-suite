"""search-vectors-inline-filter-operators-select-the-documented-items."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-inline-filter-operators-select-the-documented-items"
GROUP = "vector-search"
SERVICES = ["dynamodb"]

_INDEX = "by-embedding"
_DIMS = 3
# Each shelf holds a weight (Number inline filter) except "loose", which leaves it out.
_SHELVES = {"s-0": 5, "s-1": 15, "s-2": 25, "s-3": 35, "loose": None}


def _vector(values):
    return [{"N": repr(float(v))} for v in values]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, budget_s, what):
    """Call ``read()`` every second until ``done`` holds on its answer; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {got!r}")
        time.sleep(1)


def _index_status(ddb, table):
    t = ddb.describe_table(TableName=table)["Table"]
    return t["TableStatus"], [v.get("IndexStatus") for v in t.get("VectorIndexes", [])]


def _search(ddb, table, condition=None, values=None):
    kw = {}
    if condition is not None:
        kw = {"SearchConditionExpression": condition, "ExpressionAttributeValues": values}
    got = ddb.search_vectors(TableName=table, IndexName=_INDEX, TopK=10,
                             SearchVector=_vector([1, 0, 0]), **kw)["SearchResults"]
    return sorted(r["Item"]["shelf"]["S"] for r in got)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Number INLINE_FILTER takes <>, IN, >= and an inclusive BETWEEN in SearchConditionExpression;
    each search returns exactly the items the operator selects, and <> also matches the item
    that lacks the attribute.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchWorkingWith.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_SearchSchemaElement.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-vecfilter-")
    left = ctx.time_left()
    left = 300.0 if left is None else left

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "shelf", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"},
                              {"AttributeName": "weight", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "embedding"},
            "Dimensions": _DIMS,
            "DistanceFunction": "COSINE",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [{"AttributeName": "weight",
                              "SearchSchemaElementType": "INLINE_FILTER"}],
        }],
        Tags=[{"Key": "sim2real", "Value": table}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t),
                             "ResourceNotFoundException"))
    _poll(lambda: _index_status(ddb, table), lambda s: s == ("ACTIVE", ["ACTIVE"]),
          max(30.0, left - 120), "table and vector index ACTIVE")

    for n, (shelf, weight) in enumerate(_SHELVES.items()):
        item = {"shelf": {"S": shelf}, "embedding": {"L": _vector([1, n + 1, 0])}}
        if weight is not None:
            item["weight"] = {"N": str(weight)}
        ddb.put_item(TableName=table, Item=item)

    # The index is updated asynchronously: wait until the unfiltered search sees every item.
    everything = _poll(lambda: _search(ddb, table), lambda s: len(s) == len(_SHELVES),
                       max(30.0, left - 150), "every item searchable")
    assert everything == sorted(_SHELVES), f"unfiltered search returned {everything!r}"

    between = _search(ddb, table, "weight BETWEEN :lo AND :hi",
                      {":lo": {"N": "15"}, ":hi": {"N": "25"}})
    assert between == ["s-1", "s-2"], f"BETWEEN 15 AND 25 (inclusive) returned {between!r}"

    at_least = _search(ddb, table, "weight >= :w", {":w": {"N": "25"}})
    assert at_least == ["s-2", "s-3"], f"weight >= 25 returned {at_least!r}"

    members = _search(ddb, table, "weight IN (:a, :b)", {":a": {"N": "5"}, ":b": {"N": "35"}})
    assert members == ["s-0", "s-3"], f"weight IN (5, 35) returned {members!r}"

    others = _search(ddb, table, "weight <> :w", {":w": {"N": "15"}})
    assert others == ["loose", "s-0", "s-2", "s-3"], (
        f"weight <> 15 returned {others!r}; expected every other item, the one without weight too"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
