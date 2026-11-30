"""ddb-ss-filtered-scan-stops-at-the-unfiltered-scan-position."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-filtered-scan-stops-at-the-unfiltered-scan-position"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five records as (id, timestamp, status, category, score, name, email). Every expected set is
#: derived from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Limit=2 filtered scan returns the unfiltered page's LastEvaluatedKey even when that item is filtered out.

    The key names the last item examined, so resuming from it covers the remaining items exactly once.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx, "pos")
    plain = ddb.scan(TableName=name, Limit=2, ConsistentRead=True)
    assert (plain["Count"], plain["ScannedCount"]) == (2, 2), (
        f"an unfiltered Limit=2 scan reported Count {plain['Count']!r} / ScannedCount "
        f"{plain['ScannedCount']!r}, expected 2 / 2"
    )
    lek = plain.get("LastEvaluatedKey")
    last = plain["Items"][-1]
    assert lek == {"id": last["id"], "timestamp": last["timestamp"]}, (
        f"the unfiltered page's LastEvaluatedKey is {lek!r}, expected exactly the key of its last "
        f"item {({'id': last['id'], 'timestamp': last['timestamp']})!r}"
    )

    # Filter out exactly the status the second examined item carries, so that item is examined
    # but not returned.
    dropped = last["status"]["S"]
    flt = dict(FilterExpression="#s <> :x", ExpressionAttributeNames={"#s": "status"},
               ExpressionAttributeValues={":x": {"S": dropped}})
    filtered = ddb.scan(TableName=name, Limit=2, ConsistentRead=True, **flt)
    want = [i["id"]["S"] for i in plain["Items"] if i["status"]["S"] != dropped]
    assert [i["id"]["S"] for i in filtered["Items"]] == want, (
        f"the filtered page returned {[i['id']['S'] for i in filtered['Items']]!r}, expected "
        f"{want!r} -- the first two examined items minus those with status {dropped!r}"
    )
    assert filtered["ScannedCount"] == 2, (
        f"the filtered page examined {filtered['ScannedCount']!r} items, expected 2 under Limit=2"
    )
    assert filtered.get("LastEvaluatedKey") == lek, (
        f"the filtered page's LastEvaluatedKey is {filtered.get('LastEvaluatedKey')!r}, expected "
        f"the unfiltered page's {lek!r}: the position is the last item examined, not returned"
    )

    rest, count, scanned, _p = _scan_all(ddb, start=lek, TableName=name)
    seen = [i["id"]["S"] for i in plain["Items"]] + [i["id"]["S"] for i in rest]
    assert sorted(seen) == sorted(r[0] for r in _ROWS) and len(seen) == len(_ROWS), (
        f"the first page plus the walk resumed from its key saw {seen!r}; expected every one of "
        f"the {len(_ROWS)} ids exactly once"
    )
    assert (count, scanned) == (len(_ROWS) - 2, len(_ROWS) - 2), (
        f"the resumed walk reported Count {count!r} / ScannedCount {scanned!r}, expected "
        f"{len(_ROWS) - 2} each"
    )
    tail, _c, _s, _p = _scan_all(ddb, start=lek, TableName=name, **flt)
    assert _ids(tail) == sorted(i["id"]["S"] for i in rest if i["status"]["S"] != dropped), (
        f"the filtered walk resumed from the key returned {_ids(tail)!r}, expected the unfiltered "
        f"remainder minus status {dropped!r}"
    )

def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str) -> str:
    """A fresh (id, timestamp) table seeded with the five records in one BatchWriteItem."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbss-{short}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": _item(r)}} for r in _ROWS]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


def _ids(items) -> list:
    """The sorted id of every returned item."""
    return sorted(i["id"]["S"] for i in items)


def _scan_all(ddb, start=None, **kw) -> tuple:
    """Every page of a strongly consistent scan from ``start``: (items, Count sum, ScannedCount sum, pages)."""
    items, count, scanned, pages = [], 0, 0, 0
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(ConsistentRead=True, **kw, **extra)
        items.extend(page.get("Items", []))
        count += page["Count"]
        scanned += page["ScannedCount"]
        pages += 1
        start = page.get("LastEvaluatedKey")
        if not start:
            return items, count, scanned, pages


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
