"""gsi-filtered-scan-reads-only-index-entries-and-discards-misses."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = 'gsi-filtered-scan-reads-only-index-entries-and-discards-misses'
GROUP = 'scan-filter'
SERVICES = ['dynamodb']

_INDEX = "by-zone"
_FILTER = {
    "FilterExpression": "grade > :floor",
    "ExpressionAttributeValues": {":floor": {"N": "5"}},
}
# Four rows carry the sparse index key; two of those and one unindexed row pass the filter.
_ROWS = [
    {"rid": {"S": "r1"}, "zone": {"S": "north"}, "grade": {"N": "7"}, "memo": {"S": "kept-out"}},
    {"rid": {"S": "r2"}, "zone": {"S": "north"}, "grade": {"N": "2"}},
    {"rid": {"S": "r3"}, "zone": {"S": "south"}, "grade": {"N": "9"}, "memo": {"S": "kept-out"}},
    {"rid": {"S": "r4"}, "zone": {"S": "south"}, "grade": {"N": "1"}},
    {"rid": {"S": "r5"}, "grade": {"N": "8"}, "memo": {"S": "base-only"}},
    {"rid": {"S": "r6"}, "grade": {"N": "3"}},
]


def _scan_pages(ddb, **kwargs) -> tuple[list[dict], int, int]:
    """Items, summed Count and summed ScannedCount over every page of one Scan."""
    items: list[dict] = []
    count = scanned = 0
    for page in ddb.get_paginator("scan").paginate(**kwargs):
        items.extend(page["Items"])
        count += page["Count"]
        scanned += page["ScannedCount"]
    return items, count, scanned


def _ids(items: list[dict]) -> list[str]:
    return sorted(it["rid"]["S"] for it in items)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A filtered Scan of a sparse GSI examines only the rows the index holds and returns just the
    matches with the index's projection, while the same filter on the base table also finds rows
    the index never held.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Scan.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gsi-filter-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "rid", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "rid", "AttributeType": "S"},
            {"AttributeName": "zone", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "zone", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["grade"]},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for row in _ROWS:
        ddb.put_item(TableName=table, Item=row)

    # The index is eventually consistent: wait until it holds every row carrying its key.
    deadline = time.monotonic() + 120
    while True:
        indexed, _, _ = _scan_pages(ddb, TableName=table, IndexName=_INDEX)
        if _ids(indexed) == ["r1", "r2", "r3", "r4"]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the index never held r1..r4; last scan saw {_ids(indexed)!r}")
        time.sleep(1.0)

    hits, count, scanned = _scan_pages(ddb, TableName=table, IndexName=_INDEX, **_FILTER)
    assert _ids(hits) == ["r1", "r3"], (
        f"the filtered index scan returned rows {_ids(hits)!r}, expected ['r1', 'r3']"
    )
    assert (count, scanned) == (2, 4), (
        f"the filtered index scan reported Count/ScannedCount {(count, scanned)!r}, expected (2, 4)"
    )
    by_id = {it["rid"]["S"]: it for it in hits}
    for rid in ("r1", "r3"):
        want = {k: v for k, v in _ROWS[int(rid[1]) - 1].items() if k != "memo"}
        assert by_id[rid] == want, (
            f"index row {rid!r} came back as {by_id[rid]!r}, expected only the projection {want!r}"
        )

    base, base_count, base_scanned = _scan_pages(
        ddb, TableName=table, ConsistentRead=True, **_FILTER
    )
    assert _ids(base) == ["r1", "r3", "r5"], (
        f"the filtered base-table scan returned rows {_ids(base)!r}, expected ['r1', 'r3', 'r5']"
    )
    assert (base_count, base_scanned) == (3, 6), (
        f"the filtered base-table scan reported Count/ScannedCount {(base_count, base_scanned)!r}, "
        f"expected (3, 6)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
