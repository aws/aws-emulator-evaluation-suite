"""search-vectors-map-element-rejected-as-non-number-at-any-key-length."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-map-element-rejected-as-non-number-at-any-key-length"
GROUP = "vector-search"
SERVICES = ["dynamodb"]

_NOT_A_FLOAT = (
    "ValidationException",
    "Search vector contains invalid values. All values in the search vector must be a "
    "32-bit floating-point number attribute",
)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"SearchVectors was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name):
    """Delete the table and wait until it is gone; only ResourceNotFound counts as gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _numbers(*values):
    return [{"N": str(v)} for v in values]


def _index_ready(ddb, table, budget_s=450):
    """Poll until the table and every vector index on it report ACTIVE."""
    deadline = time.monotonic() + budget_s
    states = None
    while time.monotonic() < deadline:
        desc = ddb.describe_table(TableName=table)["Table"]
        states = (desc["TableStatus"], [v.get("IndexStatus") for v in desc.get("VectorIndexes", [])])
        if states[0] == "ACTIVE" and states[1] and all(s == "ACTIVE" for s in states[1]):
            return
        time.sleep(5)
    raise AssertionError(f"table and vector index never both ACTIVE; last {states!r}")


def _nearest(ddb, table, budget_s=120):
    """The pk of the single nearest item, polled until the index has indexed it."""
    deadline = time.monotonic() + budget_s
    hits = []
    while time.monotonic() < deadline:
        hits = ddb.search_vectors(
            TableName=table, IndexName="by-emb", TopK=1, SearchVector=_numbers(0, 1, 0),
        )["SearchResults"]
        if hits:
            return [h["Item"]["pk"]["S"] for h in hits]
        time.sleep(2)
    raise AssertionError(f"the index returned no result within {budget_s}s")


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """SearchVectors refuses a map element in SearchVector as a non-number whether its key is
    empty or 65536 characters long; a numeric search on the same index answers before and after.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-vecmap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": "by-emb",
            "VectorAttribute": {"AttributeName": "emb"},
            "Dimensions": 3,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    _index_ready(ddb, table)

    ddb.put_item(TableName=table, Item={"pk": {"S": "north"}, "emb": {"L": _numbers(0, 1, 0)}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "east"}, "emb": {"L": _numbers(1, 0, 0)}})
    assert _nearest(ddb, table) == ["north"], "the control search did not rank 'north' first"

    empty_key = [{"M": {"": {"N": "1"}}}] + _numbers(1, 0)
    got = _refusal(lambda: ddb.search_vectors(
        TableName=table, IndexName="by-emb", TopK=1, SearchVector=empty_key,
    ))
    assert got == _NOT_A_FLOAT, f"a map element with an empty key answered {got!r}"

    long_key = [{"M": {"k" * 65536: {"N": "1"}}}] + _numbers(1, 0)
    got = _refusal(lambda: ddb.search_vectors(
        TableName=table, IndexName="by-emb", TopK=1, SearchVector=long_key,
    ))
    assert got == _NOT_A_FLOAT, f"a map element with a 65536-character key answered {got!r}"

    assert _nearest(ddb, table) == ["north"], "after the refusals the search no longer ranks 'north'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
