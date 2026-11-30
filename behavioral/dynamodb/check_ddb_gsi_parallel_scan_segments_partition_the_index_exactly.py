"""ddb-gsi-parallel-scan-segments-partition-the-index-exactly."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-gsi-parallel-scan-segments-partition-the-index-exactly"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: The seeded estate, the InitialRecords custom resource's twenty rows:
#: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description). The stack's
#: CreationTime is a synth-time Date.now(), i.e. one identical value for all twenty rows and not a
#: value present in the source at all; distinct epoch-millis are used here so the numeric sort key
#: is observable. Every other field is the stack's.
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

#: The six indexes the table declares, in declaration order: (name, hash key, range key or None).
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
    """Four parallel scan segments against a GSI partition its items exactly: no two segments ever
    return the same item, and their union converges to the table. A GSI scan has no ConsistentRead,
    so the partition must hold while propagation is still catching up, not only once it is done.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-par-")
    _seed(ctx, name)
    total_segments = 4
    index = "TaskStatus_CreationTime"
    want = {(r[0], r[1]) for r in _RECORDS}

    def _scan_index_once():
        per_segment, counts = {}, {}
        for segment in range(total_segments):
            keys, count = set(), 0
            start = None
            while True:
                extra = {"ExclusiveStartKey": start} if start else {}
                page = ddb.scan(TableName=name, IndexName=index, Segment=segment,
                                TotalSegments=total_segments, **extra)
                keys |= {(i["ContentId"]["S"], i["TaskId"]["S"]) for i in page["Items"]}
                count += page["Count"]
                start = page.get("LastEvaluatedKey")
                if not start:
                    break
            per_segment[segment] = keys
            counts[segment] = count
        return per_segment, counts

    # GSI propagation lags the base-table write, so poll for convergence; the disjointness check
    # runs on every attempt, not only the last, since a bad hash can duplicate an item long before
    # the index has caught up on the rest.
    deadline = time.monotonic() + 60
    per_segment, counts, union = {}, {}, set()
    while True:
        per_segment, counts = _scan_index_once()
        union = set()
        for segment, keys in per_segment.items():
            overlap = union & keys
            assert not overlap, (
                f"segment {segment} of index {index!r} returned {sorted(overlap)!r}, which an "
                f"earlier segment also returned; an item must appear in exactly one segment"
            )
            union |= keys
        if union == want or time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    assert union == want, (
        f"index {index!r}'s {total_segments} parallel-scan segments never converged to all "
        f"{len(want)} items within 60s; the last pass covered {len(union)}, missing "
        f"{sorted(want - union)!r}"
    )

    assert sum(counts.values()) == len(union), (
        f"the per-segment Counts on index {index!r} are {counts!r}, totalling "
        f"{sum(counts.values())}, expected {len(union)!r}"
    )
    assert all(len(per_segment[s]) == counts[s] for s in per_segment), (
        f"a segment's Count on index {index!r} disagrees with the items it returned: counts "
        f"{counts!r} against sizes { {s: len(k) for s, k in per_segment.items()} !r}"
    )
    sequential = _count(ctx, name)
    assert sequential == len(union), (
        f"a sequential strongly-consistent base-table scan counts {sequential!r} items while the "
        f"parallel scan over index {index!r} covered {len(union)!r}; the two routes must agree"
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
    """The carved six-index table, waited to ACTIVE. Cleanup registered before anything else runs."""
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
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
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
    """PAGINATED count. A single Select=COUNT scan reports one page, not the table.

    Strongly consistent on the BASE table, eventually consistent on an index -- ConsistentRead is
    illegal against a GSI, and an index count is polled by its caller instead. Without the base-table
    ConsistentRead a count taken straight after a BatchWriteItem can legitimately come back short,
    which reads as a fidelity failure and is not one.
    """
    if "IndexName" not in kwargs:
        kwargs = {**kwargs, "ConsistentRead": True}
    total = 0
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, Select="COUNT", **kwargs):
        total += page["Count"]
    return total


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
