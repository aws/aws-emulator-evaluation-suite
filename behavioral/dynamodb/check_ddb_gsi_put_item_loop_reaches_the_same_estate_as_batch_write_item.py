"""ddb-gsi-put-item-loop-reaches-the-same-estate-as-batch-write-item."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-put-item-loop-reaches-the-same-estate-as-batch-write-item"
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
    """Twenty PutItems and one BatchWriteItem of the same rows leave two tables with identical items
    and identical counts in every GSI, so the batch path must maintain indexes too.
    """
    ddb = ctx.client("dynamodb")
    looped = _create_table(ctx, "sim2real-ddbgsi-loop-")
    batched = _create_table(ctx, "sim2real-ddbgsi-btch-")

    for row in _RECORDS:
        ddb.put_item(TableName=looped, Item=_item(row))
    _seed(ctx, batched)

    left = _read_all(ctx, looped)
    right = _read_all(ctx, batched)
    assert len(left) == len(_RECORDS), (
        f"the PutItem-loop table holds {len(left)} items, expected {len(_RECORDS)}"
    )
    assert left == right, (
        f"the two write routes disagree: the loop produced {sorted(left)!r} and the batch "
        f"{sorted(right)!r}"
    )
    want = {(r[0], r[1]): _item(r) for r in _RECORDS}
    assert left == want, f"the looped state is {sorted(left)!r}, expected the seeded records"

    for index, _hash_key, _range_key in _INDEXES:
        loop_count = _poll_index_count(ctx, looped, index, len(_RECORDS))
        batch_count = _poll_index_count(ctx, batched, index, len(_RECORDS))
        assert loop_count == len(_RECORDS), (
            f"index {index!r} on the PutItem-loop table holds {loop_count!r} items, expected "
            f"{len(_RECORDS)}"
        )
        assert batch_count == loop_count, (
            f"index {index!r} holds {batch_count!r} items after BatchWriteItem and {loop_count!r} "
            f"after the PutItem loop; a bulk write must maintain every index the single write does"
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


def _read_all(ctx, table: str) -> dict:
    """Every item as {(ContentId, TaskId): item}, paginated and strongly consistent."""
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[(item["ContentId"]["S"], item["TaskId"]["S"])] = item
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
