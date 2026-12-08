"""gsi-filtered-scan-examines-every-index-entry-and-bills-like-the-unfiltered-scan."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gsi-filtered-scan-examines-every-index-entry-and-bills-like-the-unfiltered-scan"
GROUP = "scan"
SERVICES = ["dynamodb"]

INDEX = "by-colour"
# pk -> colour; the two items without a colour stay out of the sparse index.
ESTATE = {
    "item-a": "red",
    "item-b": "red",
    "item-c": "blue",
    "item-d": "green",
    "item-e": None,
    "item-f": None,
}
INDEXED = {pk for pk, colour in ESTATE.items() if colour}
RED = {pk for pk, colour in ESTATE.items() if colour == "red"}
# About 3 KB per indexed item: the four index entries span more 4 KB read units than the two matches.
PAD = "p" * 3000


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _until(read, done, what: str, budget_s: float = 90.0):
    """Repeat ``read()`` until ``done(result)``; index reads converge after the base writes."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never converged within {budget_s}s; last answer {result!r}")
        time.sleep(1)


def _pks(page) -> set:
    return {item["pk"]["S"] for item in page["Items"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Scan of a sparse global secondary index with a FilterExpression still examines every
    index entry (ScannedCount), returns only the matches, and consumes exactly the index read
    capacity of the same Scan without a filter, more than reading the matches alone costs.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Scan.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gsiscan-")

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "colour", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": INDEX,
                "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    for n, (pk, colour) in enumerate(sorted(ESTATE.items())):
        item = {"pk": {"S": pk}, "n": {"N": str(n)}}
        if colour:
            item["colour"] = {"S": colour}
            item["pad"] = {"S": PAD}
        ddb.put_item(TableName=table, Item=item)

    base = ddb.scan(TableName=table, ConsistentRead=True)
    assert (base["Count"], base["ScannedCount"], _pks(base)) == (6, 6, set(ESTATE)), (
        f"base-table scan saw Count={base['Count']!r} ScannedCount={base['ScannedCount']!r} "
        f"items={sorted(_pks(base))!r}, expected all six items"
    )

    def scan_index(**extra):
        return ddb.scan(TableName=table, IndexName=INDEX, ReturnConsumedCapacity="INDEXES", **extra)

    plain = _until(scan_index, lambda r: _pks(r) == INDEXED, "the unfiltered index scan")
    assert (plain["Count"], plain["ScannedCount"]) == (4, 4), (
        f"unfiltered index scan reported Count={plain['Count']!r} "
        f"ScannedCount={plain['ScannedCount']!r}, expected 4 and 4 (the two uncoloured items are "
        "not in the sparse index)"
    )
    plain_cap = plain["ConsumedCapacity"]
    index_cap = plain_cap.get("GlobalSecondaryIndexes", {}).get(INDEX, {}).get("CapacityUnits", 0)
    assert index_cap > 0, f"the index scan charged the index nothing: {plain_cap!r}"

    red = _until(
        lambda: scan_index(
            FilterExpression="colour = :c", ExpressionAttributeValues={":c": {"S": "red"}}
        ),
        lambda r: r["ScannedCount"] == 4,
        "the filtered index scan",
    )
    assert _pks(red) == RED and red["Count"] == 2, (
        f"filter colour=red returned {sorted(_pks(red))!r} with Count={red['Count']!r}, "
        f"expected {sorted(RED)!r} and 2"
    )
    assert red["ScannedCount"] == 4, (
        f"filtered index scan examined {red['ScannedCount']!r} entries, expected every one of 4"
    )
    assert red["ConsumedCapacity"] == plain_cap, (
        f"filtered index scan consumed {red['ConsumedCapacity']!r}, unfiltered consumed "
        f"{plain_cap!r}; the filter must not change the capacity read"
    )

    matches = _until(
        lambda: ddb.query(
            TableName=table,
            IndexName=INDEX,
            KeyConditionExpression="colour = :c",
            ExpressionAttributeValues={":c": {"S": "red"}},
            ReturnConsumedCapacity="INDEXES",
        ),
        lambda r: _pks(r) == RED,
        "the index query for the matches",
    )
    match_cap = matches["ConsumedCapacity"]["GlobalSecondaryIndexes"][INDEX]["CapacityUnits"]
    red_cap = red["ConsumedCapacity"]["GlobalSecondaryIndexes"][INDEX]["CapacityUnits"]
    assert red_cap > match_cap > 0, (
        f"filtered index scan charged the index {red_cap!r} units and reading only the two "
        f"matching entries charged {match_cap!r}; the filtered scan must bill the discarded "
        "entries too, so it must cost strictly more"
    )

    none = _until(
        lambda: scan_index(FilterExpression="n > :big", ExpressionAttributeValues={":big": {"N": "100"}}),
        lambda r: r["ScannedCount"] == 4,
        "the never-matching index scan",
    )
    assert none["Items"] == [] and none["Count"] == 0, (
        f"a filter no entry satisfies returned {none['Items']!r} with Count={none['Count']!r}"
    )
    assert none["ConsumedCapacity"] == plain_cap, (
        f"never-matching index scan consumed {none['ConsumedCapacity']!r}, unfiltered consumed "
        f"{plain_cap!r}; discarding every entry still reads them all"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
