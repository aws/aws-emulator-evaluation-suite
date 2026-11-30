"""ddb-gsi-reseeding-a-row-without-its-assignee-withdraws-it-from-that-index-only."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-reseeding-a-row-without-its-assignee-withdraws-it-from-that-index-only"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: The seeded estate: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description).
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

#: The six indexes the table declares: (name, hash key, range key or None).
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


_SPARSE_INDEX = "AssignedTo_TaskStatus"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-seeding one row without AssignedTo withdraws it from the AssignedTo_TaskStatus index only; the other five indexes keep serving it, and restoring the row re-indexes it.

    An overwrite that drops an index key must remove the stale index entry, not leave it serving the old assignee.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/bp-indexes-general-sparse-indexes.html
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-sparse-")
    _seed(ctx, name)
    for index, _hash_key, _range_key in _INDEXES:
        _poll(lambda index=index: _count(ddb, name, IndexName=index), lambda n: n == len(_RECORDS),
              f"index {index!r} counts all {len(_RECORDS)} seeded items")

    row = _RECORDS[11]
    who, status = row[4], row[2]
    unassigned = {k: v for k, v in _item(row).items() if k != "AssignedTo"}
    edited = [_item(r) for r in _RECORDS]
    edited[11] = unassigned
    _write(ddb, name, edited)

    stored = ddb.get_item(TableName=name, Key={"ContentId": {"S": row[0]}, "TaskId": {"S": row[1]}},
                          ConsistentRead=True)["Item"]
    assert stored == unassigned, f"the re-seeded row reads {stored!r}, expected {unassigned!r}"

    peers = {r[0] for r in _RECORDS if r[4] == who and r[0] != row[0]}
    _poll(lambda: _assignee(ddb, name, who), lambda got: got == peers,
          f"the {_SPARSE_INDEX} index lists {sorted(peers)!r} for {who}")
    _poll(lambda: _count(ddb, name, IndexName=_SPARSE_INDEX), lambda n: n == len(_RECORDS) - 1,
          f"index {_SPARSE_INDEX!r} counts {len(_RECORDS) - 1} items")
    for index, _hash_key, _range_key in _INDEXES:
        if index != _SPARSE_INDEX:
            _poll(lambda index=index: _count(ddb, name, IndexName=index), lambda n: n == len(_RECORDS),
                  f"index {index!r} still counts {len(_RECORDS)} after the overwrite: only the index "
                  f"keyed on the dropped attribute loses the item")
    via_status = _poll(
        lambda: [i for i in ddb.query(
            TableName=name, IndexName="TaskStatus_CreationTime",
            KeyConditionExpression="TaskStatus = :s AND CreationTime = :c",
            ExpressionAttributeValues={":s": {"S": status}, ":c": {"N": str(row[3])}})["Items"]],
        lambda items: items == [unassigned],
        "the TaskStatus_CreationTime index serves the overwritten row without AssignedTo")
    assert via_status == [unassigned], f"the status index serves {via_status!r}"

    _seed(ctx, name)
    _poll(lambda: _assignee(ddb, name, who), lambda got: got == peers | {row[0]},
          f"the {_SPARSE_INDEX} index lists {row[0]} again once the row is restored")


def _write(ddb, table: str, items: list) -> None:
    for start in range(0, len(items), 25):
        resp = ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": item}} for item in items[start:start + 25]]})
        assert resp["UnprocessedItems"] == {}, (
            f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
        )


def _count(ddb, table: str, **kwargs) -> int:
    """Paginated Select=COUNT; a single page reports one page, not the index."""
    total, start = 0, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=table, Select="COUNT", **kwargs, **extra)
        total += page["Count"]
        start = page.get("LastEvaluatedKey")
        if not start:
            return total


def _assignee(ddb, table: str, who: str) -> set:
    items, start = [], None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.query(TableName=table, IndexName=_SPARSE_INDEX,
                         KeyConditionExpression="AssignedTo = :w",
                         ExpressionAttributeValues={":w": {"S": who}}, **extra)
        items.extend(page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return {i["ContentId"]["S"] for i in items}


def _poll(probe, predicate, description: str, timeout_s: float = 180.0):
    """GSIs are maintained asynchronously: poll until the predicate holds, raise at the deadline."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(2.0)
    raise AssertionError(f"{description}: not reached within {timeout_s}s, last {last!r}")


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
    """The six-index table, waited to ACTIVE. Cleanup registered before anything else runs."""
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




if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
