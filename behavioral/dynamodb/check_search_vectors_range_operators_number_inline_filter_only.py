"""search-vectors-range-operators-number-inline-filter-only."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-range-operators-number-inline-filter-only"
GROUP = "vector"
SERVICES = ["dynamodb"]

_ROWS = {"r1": (3, "ash"), "r2": (8, "birch"), "r3": (13, "cedar"), "r4": (21, "elm")}


def _floats(*values):
    return [{"N": repr(float(v))} for v in values]


def _refusal(call, what):
    """The Error dict ``call`` is refused with; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"{what}: accepted, expected a refusal: {answer!r}")


def _drop_table(ddb, table):
    """Delete the table once it accepts a delete, then wait until it is gone."""

    def undo() -> None:
        for attempt in range(10):
            try:
                ddb.delete_table(TableName=table)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ResourceInUseException" or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 30))
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
        )

    return undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Range comparators in SearchConditionExpression select by value on a Number inline filter,
    and the same comparators on a String inline filter are refused naming operator and type.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-vrg-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "weight", "AttributeType": "N"},
                              {"AttributeName": "wood", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": "weight-vectors",
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": 2,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "SearchSchema": [
                {"AttributeName": "weight", "SearchSchemaElementType": "INLINE_FILTER"},
                {"AttributeName": "wood", "SearchSchemaElementType": "INLINE_FILTER"},
            ],
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))

    deadline = time.monotonic() + min(300.0, (ctx.time_left() or 600.0) / 2)
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        states = [v.get("IndexStatus") for v in desc.get("VectorIndexes", [])]
        if desc["TableStatus"] == "ACTIVE" and states == ["ACTIVE"]:
            break
        assert time.monotonic() < deadline, f"table {desc['TableStatus']!r}, index {states!r}"
        time.sleep(2)

    for n, (key, (weight, wood)) in enumerate(sorted(_ROWS.items())):
        ddb.put_item(TableName=table, Item={"pk": {"S": key}, "weight": {"N": str(weight)},
                                            "wood": {"S": wood}, "vec": {"L": _floats(n, 2)}})

    def search(expr=None, values=None):
        extra = {}
        if expr:
            extra = {"SearchConditionExpression": expr, "ExpressionAttributeValues": values}
        hits = ddb.search_vectors(TableName=table, IndexName="weight-vectors", TopK=10,
                                  SearchVector=_floats(0, 0), **extra)["SearchResults"]
        return {h["Item"]["pk"]["S"] for h in hits}

    seen: set[str] = set()
    settle_by = time.monotonic() + 180
    while time.monotonic() < settle_by:
        seen = search()
        if seen == set(_ROWS):
            break
        time.sleep(2)
    assert seen == set(_ROWS), f"unfiltered search never returned every written item: {seen!r}"

    cases = (
        ("weight > :a", {":a": {"N": "8"}}, {"r3", "r4"}),
        ("weight < :a", {":a": {"N": "8"}}, {"r1"}),
        ("weight <= :a", {":a": {"N": "8"}}, {"r1", "r2"}),
        ("weight >= :a", {":a": {"N": "21"}}, {"r4"}),
        ("weight BETWEEN :a AND :b", {":a": {"N": "8"}, ":b": {"N": "13"}}, {"r2", "r3"}),
    )
    for expr, values, expected in cases:
        got = search(expr, values)
        assert got == expected, f"{expr!r} with {values!r} returned {sorted(got)!r}"

    for expr, operator, values in (
        ("wood > :a", ">", {":a": {"S": "birch"}}),
        ("wood < :a", "<", {":a": {"S": "birch"}}),
        ("wood <= :a", "<=", {":a": {"S": "birch"}}),
        ("wood >= :a", ">=", {":a": {"S": "birch"}}),
        ("wood BETWEEN :a AND :b", "BETWEEN", {":a": {"S": "ash"}, ":b": {"S": "cedar"}}),
    ):
        err = _refusal(lambda e=expr, v=values: search(e, v), f"{expr!r} on a String inline filter")
        assert err.get("Code") == "ValidationException", f"{expr!r}: got {err!r}"
        expected_msg = (
            "SearchConditionExpression allows this operator only on Number (N) attributes; "
            f"operator: {operator}, attribute: wood, attribute type: S"
        )
        assert err.get("Message") == expected_msg, f"{expr!r}: message {err.get('Message')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
