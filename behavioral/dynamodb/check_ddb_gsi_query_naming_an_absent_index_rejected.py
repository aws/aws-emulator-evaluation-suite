"""ddb-gsi-query-naming-an-absent-index-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-query-naming-an-absent-index-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

#: The seeded estate: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description).
#: CreationTime is a distinct epoch-millis value per row so the numeric sort key is observable.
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

#: The table's six GSIs, in creation order: (name, hash key, range key or None).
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Querying an index the table does not have raises ValidationException naming the index, not
    a quiet scan of the base table with none of the index's key semantics.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-noidx-")
    _seed(ctx, name)

    # Break exactly one thing: a plausible index name the table does not carry.
    bad_index = "TaskStatus"
    got = _error(lambda: ddb.query(
        TableName=name, IndexName=bad_index,
        KeyConditionExpression="TaskStatus = :st",
        ExpressionAttributeValues={":st": {"S": "BLOCKED"}}))
    assert got == ("ValidationException", f"The table does not have the specified index: {bad_index}"), (
        f"a query against an absent index raised {got!r}, expected "
        f"('ValidationException', 'The table does not have the specified index: {bad_index}')"
    )

    # The effect is absent: nothing was read and the table is unchanged.
    assert _count(ctx, name) == len(_RECORDS), (
        f"the table holds {_count(ctx, name)!r} items after the rejected query, expected "
        f"{len(_RECORDS)}"
    )

    # Positive control 1: the REAL index of that name resolves.
    arrived = _poll_index_count(ctx, name, "TaskStatus_CreationTime", len(_RECORDS))
    assert arrived == len(_RECORDS), (
        f"the index held {arrived!r} of {len(_RECORDS)} items, so the control cannot run"
    )
    blocked = [r for r in _RECORDS if r[2] == "BLOCKED"]
    ok = ddb.query(TableName=name, IndexName="TaskStatus_CreationTime",
                   KeyConditionExpression="TaskStatus = :st",
                   ExpressionAttributeValues={":st": {"S": "BLOCKED"}})
    assert ok["Count"] == len(blocked), (
        f"the control query on the real index returned {ok['Count']!r} items, expected "
        f"{len(blocked)} -- the predicate is right, only the index name was not"
    )
    # Positive control 2: the same predicate as a base-table SCAN filter also works, so the
    # rejection above is about index resolution and not about the predicate.
    filtered = ddb.scan(TableName=name, Select="COUNT", FilterExpression="TaskStatus = :st",
                        ExpressionAttributeValues={":st": {"S": "BLOCKED"}}, ConsistentRead=True)
    assert filtered["Count"] == len(blocked), (
        f"the base-table filter control returned {filtered['Count']!r}, expected {len(blocked)}"
    )


# ===== helpers =====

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
    """The six-GSI table, waited to ACTIVE. Cleanup registered before anything else runs."""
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


def _error(fn) -> tuple:
    """The AWS (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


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
