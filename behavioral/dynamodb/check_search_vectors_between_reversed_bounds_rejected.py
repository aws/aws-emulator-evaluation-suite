"""search-vectors-between-reversed-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-between-reversed-bounds-rejected"
GROUP = "vector-search"
SERVICES = ["dynamodb"]

_INDEX = "by-reading"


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _index_status(ddb, table):
    t = ddb.describe_table(TableName=table)["Table"]
    return t["TableStatus"], [v.get("IndexStatus") for v in t.get("VectorIndexes", [])]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A Number inline filter's BETWEEN needs its lower bound first: reading BETWEEN 10 AND 30
    returns the item in range, while BETWEEN 30 AND 10 is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchWorkingWith.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-vecbtw-")
    left = ctx.time_left()
    left = 300.0 if left is None else left

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "probe", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "probe", "AttributeType": "S"},
                              {"AttributeName": "reading", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "signal"},
            "Dimensions": 2,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [{"AttributeName": "reading",
                              "SearchSchemaElementType": "INLINE_FILTER"}],
        }],
        Tags=[{"Key": "sim2real", "Value": table}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t),
                             "ResourceNotFoundException"))
    _poll(lambda: _index_status(ddb, table), lambda s: s == ("ACTIVE", ["ACTIVE"]),
          max(30.0, left - 120), "table and vector index ACTIVE")

    for probe, reading, vec in (("p-low", 5, [1, 0]), ("p-mid", 20, [0, 1]),
                                ("p-high", 40, [1, 1])):
        ddb.put_item(TableName=table, Item={"probe": {"S": probe}, "reading": {"N": str(reading)},
                                            "signal": {"L": _vector(vec)}})

    def search(lo, hi):
        return ddb.search_vectors(
            TableName=table, IndexName=_INDEX, TopK=5, SearchVector=_vector([0, 0]),
            SearchConditionExpression="reading BETWEEN :lo AND :hi",
            ExpressionAttributeValues={":lo": {"N": lo}, ":hi": {"N": hi}},
        )["SearchResults"]

    # Positive control: the same expression with the bounds in order; the index fills
    # asynchronously, so the in-range item is polled for.
    found = _poll(lambda: [r["Item"]["probe"]["S"] for r in search("10", "30")],
                  bool, max(30.0, left - 150), "the in-range item searchable")
    assert found == ["p-mid"], f"reading BETWEEN 10 AND 30 returned {found!r}"

    lo, hi = "30", "10"
    got = _refusal(lambda: search(lo, hi))
    want = ("ValidationException",
            "Invalid SearchConditionExpression: The BETWEEN operator requires upper bound to be "
            "greater than or equal to lower bound; lower bound operand: AttributeValue: "
            f"{{N:{lo}}}, upper bound operand: AttributeValue: {{N:{hi}}}")
    assert got == want, f"reading BETWEEN 30 AND 10 gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
