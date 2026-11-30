"""ddb-gsi-composite-index-sort-key-narrows-within-the-partition."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-composite-index-sort-key-narrows-within-the-partition"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description).
#: CreationTime values are distinct epoch-millis so the numeric sort key is observable.
_RECORDS = (
    ("CONT001", "TASK001", "PENDING", 1700000001000, "user1@example.com", "HIGH", "Initial task 1"),
    ("CONT002", "TASK002", "IN_PROGRESS", 1700000002000, "user2@example.com", "MEDIUM", "Initial task 2"),
    ("CONT003", "TASK003", "COMPLETED", 1700000003000, "user3@example.com", "LOW", "Content review task"),
    ("CONT004", "TASK004", "PENDING", 1700000004000, "user4@example.com", "HIGH", "Security audit task"),
    ("CONT005", "TASK005", "IN_PROGRESS", 1700000005000, "user1@example.com", "MEDIUM", "Database optimization"),
    ("CONT006", "TASK006", "BLOCKED", 1700000006000, "user2@example.com", "HIGH", "API integration"),
    ("CONT007", "TASK007", "PENDING", 1700000007000, "user3@example.com", "LOW", "Documentation update"),
    ("CONT008", "TASK008", "IN_PROGRESS", 1700000008000, "user4@example.com", "MEDIUM", "Performance testing"),
    ("CONT009", "TASK009", "COMPLETED", 1700000009000, "user1@example.com", "HIGH", "Code review"),
    ("CONT010", "TASK010", "PENDING", 1700000010000, "user2@example.com", "MEDIUM", "UI enhancement"),
    ("CONT011", "TASK011", "IN_PROGRESS", 1700000011000, "user3@example.com", "HIGH", "Security patch"),
    ("CONT012", "TASK012", "BLOCKED", 1700000012000, "user4@example.com", "LOW", "Database backup"),
    ("CONT013", "TASK013", "COMPLETED", 1700000013000, "user1@example.com", "MEDIUM", "Load testing"),
    ("CONT014", "TASK014", "PENDING", 1700000014000, "user2@example.com", "HIGH", "Feature implementation"),
    ("CONT015", "TASK015", "IN_PROGRESS", 1700000015000, "user3@example.com", "LOW", "Bug fixing"),
    ("CONT016", "TASK016", "COMPLETED", 1700000016000, "user4@example.com", "MEDIUM", "User acceptance testing"),
    ("CONT017", "TASK017", "BLOCKED", 1700000017000, "user1@example.com", "HIGH", "Infrastructure upgrade"),
    ("CONT018", "TASK018", "PENDING", 1700000018000, "user2@example.com", "LOW", "Monitoring setup"),
    ("CONT019", "TASK019", "IN_PROGRESS", 1700000019000, "user3@example.com", "MEDIUM", "Data migration"),
    ("CONT020", "TASK020", "COMPLETED", 1700000020000, "user4@example.com", "HIGH", "Final deployment"),
)

#: The six GSIs: (name, hash key, range key or None).
_INDEXES = (
    ("TaskStatus_CreationTime", ("TaskStatus", "S"), ("CreationTime", "N")),
    ("TaskId", ("TaskId", "S"), None),
    ("CreationTime", ("CreationTime", "N"), None),
    ("ContentIdOnly", ("ContentId", "S"), None),
    ("AssignedTo_TaskStatus", ("AssignedTo", "S"), ("TaskStatus", "S")),
    ("Priority_CreationTime", ("Priority", "S"), ("CreationTime", "N")),
)

#: Every attribute that appears in a key schema, and only those: the six a create must declare.
_ATTRS = (("ContentId", "S"), ("TaskId", "S"), ("TaskStatus", "S"), ("CreationTime", "N"),
          ("AssignedTo", "S"), ("Priority", "S"))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GSI query adding the sort key returns a strict subset of the partition-only query, and the
    per-status subsets partition the partition exactly, with nothing lost or double-counted.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-narrow-")
    _seed(ctx, name)
    who = "user1@example.com"
    expected = [r for r in _RECORDS if r[4] == who]
    arrived = _poll_index_count(ctx, name, "AssignedTo_TaskStatus", len(_RECORDS))
    assert arrived == len(_RECORDS), (
        f"the index held {arrived!r} of {len(_RECORDS)} items; nothing below grades until it drains"
    )

    partition = ddb.query(
        TableName=name, IndexName="AssignedTo_TaskStatus",
        KeyConditionExpression="AssignedTo = :who",
        ExpressionAttributeValues={":who": {"S": who}})
    assert partition["Count"] == len(expected), (
        f"the partition-only query for {who!r} returned {partition['Count']!r} items, expected "
        f"{len(expected)}"
    )
    statuses = sorted({r[2] for r in expected})
    assert len(statuses) > 1, (
        f"the seed gives {who!r} only the status(es) {statuses!r}; the narrowing below needs at "
        f"least two to be discriminating"
    )

    narrowed_total, seen = 0, set()
    for status in statuses:
        page = ddb.query(
            TableName=name, IndexName="AssignedTo_TaskStatus",
            KeyConditionExpression="AssignedTo = :who AND TaskStatus = :st",
            ExpressionAttributeValues={":who": {"S": who}, ":st": {"S": status}})
        want = [r for r in expected if r[2] == status]
        assert page["Count"] == len(want), (
            f"narrowing {who!r} to status {status!r} returned {page['Count']!r} items, expected "
            f"{len(want)} -- an emulator ignoring the sort key returns the whole partition "
            f"({len(expected)})"
        )
        assert page["Count"] < partition["Count"], (
            f"narrowing to {status!r} returned {page['Count']!r} items, which is not fewer than the "
            f"partition's {partition['Count']!r}"
        )
        for item in page["Items"]:
            assert item["TaskStatus"]["S"] == status, (
                f"the narrowed query returned {item['ContentId']['S']!r} with status "
                f"{item['TaskStatus']['S']!r}, not {status!r}"
            )
            seen.add(item["ContentId"]["S"])
        narrowed_total += page["Count"]

    assert narrowed_total == len(expected), (
        f"the per-status subsets total {narrowed_total} items against a partition of "
        f"{len(expected)}; they must partition it exactly"
    )
    assert seen == {r[0] for r in expected}, (
        f"the subsets covered {sorted(seen)!r}, expected {sorted(r[0] for r in expected)!r}"
    )


def _item(row) -> dict:
    content_id, task_id, status, created, who, priority, description = row
    return {"ContentId": {"S": content_id}, "TaskId": {"S": task_id},
            "TaskStatus": {"S": status}, "CreationTime": {"N": str(created)},
            "AssignedTo": {"S": who}, "Priority": {"S": priority},
            "Description": {"S": description}}


def _index_defs() -> list:
    defs = []
    for index, hash_key, range_key in _INDEXES:
        schema = [{"AttributeName": hash_key[0], "KeyType": "HASH"}]
        if range_key is not None:
            schema.append({"AttributeName": range_key[0], "KeyType": "RANGE"})
        defs.append({"IndexName": index, "KeySchema": schema,
                     "Projection": {"ProjectionType": "ALL"}})
    return defs


def _create_table(ctx, prefix: str) -> str:
    """Create the six-GSI table and wait for it to become ACTIVE."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "ContentId", "KeyType": "HASH"},
                   {"AttributeName": "TaskId", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": t} for n, t in _ATTRS],
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=_index_defs(),
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _seed(ctx, table: str, rows=_RECORDS) -> None:
    """BatchWriteItem in 25-item batches, which is the API's own maximum."""
    ddb = ctx.client("dynamodb")
    rows = list(rows)
    for start in range(0, len(rows), 25):
        resp = ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": _item(row)}} for row in rows[start:start + 25]]})
        assert resp["UnprocessedItems"] == {}, (
            f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
        )


def _count(ctx, table: str, **kwargs) -> int:
    """Paginated Select=COUNT scan; a single page does not count the whole table."""
    # ConsistentRead is illegal on a GSI; on the base table it keeps a post-write count exact.
    if "IndexName" not in kwargs:
        kwargs = {**kwargs, "ConsistentRead": True}
    total = 0
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, Select="COUNT", **kwargs):
        total += page["Count"]
    return total


def _poll_index_count(ctx, table: str, index: str, want: int, timeout_s: float = 120.0) -> int:
    """A GSI is written asynchronously, so poll it to the expected cardinality."""
    import time

    deadline = time.monotonic() + timeout_s
    last = -1
    while time.monotonic() < deadline:
        last = _count(ctx, table, IndexName=index)
        if last == want:
            return last
        time.sleep(2.0)
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
