"""ddb-gsi-query-by-partition-key-returns-the-whole-record."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-gsi-query-by-partition-key-returns-the-whole-record"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: The seeded estate, twenty rows of
#: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description). Each row's
#: CreationTime is a distinct epoch-millis value so the numeric sort key is observable.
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
    """A Query on a hash-only GSI's partition key returns the one item there, with every attribute
    the index's ALL projection carries -- Description included -- and CreationTime still typed N.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Query.html
    """
    name = _create_table(ctx, "sim2real-ddbgsi-fetch-")
    _seed(ctx, name)

    target = next(r for r in _RECORDS if r[1] == "TASK012")
    resp = _poll_index_query(ctx, name, "ContentIdOnly", target[0])
    assert resp["Count"] == 1, (
        f"the GSI partition-key query for {target[0]!r} returned {resp['Count']!r} items, expected 1"
    )
    assert resp["ScannedCount"] == 1, (
        f"the GSI query examined {resp['ScannedCount']!r} items to return 1; a key condition must "
        f"touch only its own partition, not the index"
    )
    got = resp["Items"][0]
    assert got == _item(target), (
        f"the GSI-fetched record is {got!r}, expected the seeded {_item(target)!r} -- all seven "
        f"attributes, `Description` included"
    )
    assert set(got) == {"ContentId", "TaskId", "TaskStatus", "CreationTime", "AssignedTo",
                        "Priority", "Description"}, (
        f"the GSI-fetched record carries attributes {sorted(got)!r}; an ALL-projection index "
        f"query returns the whole item and must not project"
    )
    assert list(got["CreationTime"]) == ["N"], (
        f"CreationTime came back typed {list(got['CreationTime'])!r}, expected ['N'] -- a numeric "
        f"attribute must not degrade to a string"
    )
    assert int(got["CreationTime"]["N"]) == target[3], (
        f"CreationTime reads {got['CreationTime']['N']!r}, expected {target[3]!r}"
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


def _poll_index_query(ctx, table: str, index: str, content_id: str, timeout_s: float = 120.0) -> dict:
    """Query `index` for `content_id`, retried until it appears. A GSI is written asynchronously,
    and ConsistentRead is illegal against one."""
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = ddb.query(TableName=table, IndexName=index,
                         KeyConditionExpression="ContentId = :cid",
                         ExpressionAttributeValues={":cid": {"S": content_id}})
        if last["Count"] == 1:
            return last
        time.sleep(2.0)
    raise AssertionError(
        f"the {index!r} GSI query for {content_id!r} did not reach 1 item within {timeout_s}s, "
        f"last response {last!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
