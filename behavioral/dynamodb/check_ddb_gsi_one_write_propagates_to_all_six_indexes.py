"""ddb-gsi-one-write-propagates-to-all-six-indexes."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-one-write-propagates-to-all-six-indexes"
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
    """One PutItem becomes queryable with the full item through each of six GSIs' own keys, and a
    DeleteItem withdraws it from all six.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-fan-")
    _seed(ctx, name)
    for index, _hash_key, _range_key in _INDEXES:
        drained = _poll_index_count(ctx, name, index, len(_RECORDS))
        assert drained == len(_RECORDS), (
            f"index {index!r} held {drained!r} of {len(_RECORDS)} seeded items; the fan-out below "
            f"is not evidence until every index has drained"
        )

    fresh = ("CONT099", "TASK099", "ESCALATED", 1700000099000, "user9@example.com", "CRITICAL",
             "Propagation probe")
    ddb.put_item(TableName=name, Item=_item(fresh))
    immediate = ddb.get_item(TableName=name, ConsistentRead=True,
                             Key={"ContentId": {"S": fresh[0]}, "TaskId": {"S": fresh[1]}})
    assert immediate["Item"] == _item(fresh), (
        f"the base table reads back {immediate.get('Item')!r} immediately after the write; the "
        f"strongly consistent base read is the control that proves the write landed at all"
    )

    for index, hash_key, _range_key in _INDEXES:
        value = {"ContentId": fresh[0], "TaskId": fresh[1], "TaskStatus": fresh[2],
                 "CreationTime": fresh[3], "AssignedTo": fresh[4], "Priority": fresh[5]}[hash_key[0]]
        typed = {hash_key[1]: str(value)}
        found = _poll_query(ctx, name, index, hash_key[0], typed, 1)
        assert found == 1, (
            f"index {index!r} never returned the new item keyed on {hash_key[0]}={value!r} within "
            f"the window; it reported {found!r} matches"
        )
        page = ddb.query(TableName=name, IndexName=index,
                         KeyConditionExpression=f"{hash_key[0]} = :key",
                         ExpressionAttributeValues={":key": typed})
        assert page["Items"][0] == _item(fresh), (
            f"index {index!r} returned {page['Items'][0]!r}, expected the whole item "
            f"{_item(fresh)!r} -- every index projects ALL attributes"
        )

    ddb.delete_item(TableName=name,
                    Key={"ContentId": {"S": fresh[0]}, "TaskId": {"S": fresh[1]}})
    for index, hash_key, _range_key in _INDEXES:
        value = {"ContentId": fresh[0], "TaskId": fresh[1], "TaskStatus": fresh[2],
                 "CreationTime": fresh[3], "AssignedTo": fresh[4], "Priority": fresh[5]}[hash_key[0]]
        typed = {hash_key[1]: str(value)}
        remaining = _poll_query(ctx, name, index, hash_key[0], typed, 0)
        assert remaining == 0, (
            f"index {index!r} still returns {remaining!r} match(es) for {hash_key[0]}={value!r} "
            f"after the base delete; a delete must withdraw from every index, not leave a tombstone"
        )
    assert _count(ctx, name) == len(_RECORDS), (
        f"the base table holds {_count(ctx, name)!r} items after the probe was deleted, expected "
        f"the {len(_RECORDS)} seeded ones"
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


def _poll_index_count(ctx, table: str, index: str, want: int, timeout_s: float = 180.0) -> int:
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


def _poll_query(ctx, table: str, index: str, key_name: str, typed: dict, want: int,
                timeout_s: float = 180.0) -> int:
    """Poll an index query to the expected match count. Returns the last count seen."""
    import time

    deadline = time.monotonic() + timeout_s
    last = -1
    while time.monotonic() < deadline:
        last = ctx.client("dynamodb").query(
            TableName=table, IndexName=index, Select="COUNT",
            KeyConditionExpression=f"{key_name} = :key",
            ExpressionAttributeValues={":key": typed})["Count"]
        if last == want:
            return last
        time.sleep(2.0)
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
