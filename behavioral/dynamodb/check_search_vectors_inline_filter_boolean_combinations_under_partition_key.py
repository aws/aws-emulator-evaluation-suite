"""search-vectors-inline-filter-boolean-combinations-under-partition-key."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-inline-filter-boolean-combinations-under-partition-key"
GROUP = "vector"
SERVICES = ["dynamodb"]

_ROWS = {
    "m1": ("east", 2, "matte"),
    "m2": ("east", 4, "gloss"),
    "m3": ("east", 6, "matte"),
    "m4": ("east", 8, "gloss"),
    "m5": ("west", 4, "matte"),
}


def _floats(*values):
    return [{"N": repr(float(v))} for v in values]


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Under a vector index partition key, AND, OR and NOT over inline filters combine as boolean
    logic: each search returns exactly the partition's items the whole condition admits.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-vbc-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "zone", "AttributeType": "S"},
                              {"AttributeName": "tier", "AttributeType": "N"},
                              {"AttributeName": "coat", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": "zone-vectors",
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": 2,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "SearchSchema": [
                {"AttributeName": "zone", "SearchSchemaElementType": "HASH"},
                {"AttributeName": "tier", "SearchSchemaElementType": "INLINE_FILTER"},
                {"AttributeName": "coat", "SearchSchemaElementType": "INLINE_FILTER"},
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

    for n, (key, (zone, tier, coat)) in enumerate(sorted(_ROWS.items())):
        ddb.put_item(TableName=table, Item={"pk": {"S": key}, "zone": {"S": zone},
                                            "tier": {"N": str(tier)}, "coat": {"S": coat},
                                            "vec": {"L": _floats(n, 3)}})

    def search(expr, values):
        hits = ddb.search_vectors(
            TableName=table, IndexName="zone-vectors", TopK=10, SearchVector=_floats(0, 0),
            SearchConditionExpression=f"#z = :z AND {expr}" if expr else "#z = :z",
            ExpressionAttributeNames={"#z": "zone"},
            ExpressionAttributeValues={":z": {"S": "east"}, **values},
        )["SearchResults"]
        return {h["Item"]["pk"]["S"] for h in hits}

    east = {k for k, row in _ROWS.items() if row[0] == "east"}
    seen: set[str] = set()
    settle_by = time.monotonic() + 180
    while time.monotonic() < settle_by:
        seen = search("", {})
        if seen == east:
            break
        time.sleep(2)
    assert seen == east, f"the east partition never returned exactly {sorted(east)!r}: {seen!r}"

    cases = (
        ("coat = :f AND tier > :n", {":f": {"S": "matte"}, ":n": {"N": "2"}}, {"m3"}),
        ("(coat = :f OR tier = :n)", {":f": {"S": "matte"}, ":n": {"N": "8"}}, {"m1", "m3", "m4"}),
        ("NOT coat = :f", {":f": {"S": "matte"}}, {"m2", "m4"}),
        ("NOT (coat = :f OR tier < :n)", {":f": {"S": "gloss"}, ":n": {"N": "3"}}, {"m3"}),
    )
    for expr, values, expected in cases:
        got = search(expr, values)
        assert got == expected, f"zone = east AND {expr!r} returned {sorted(got)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
