"""ddb-gsi-batch-get-item-resolves-every-composite-key."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-batch-get-item-resolves-every-composite-key"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: The twenty seeded records:
#: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description). Each row
#: carries a distinct epoch-millis CreationTime so the numeric sort key is observable.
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
    """BatchGetItem over all twenty composite keys returns all twenty whole items, with nothing
    unprocessed and no capacity nobody asked for. A key whose partition exists but whose sort key
    does not is simply absent from Responses, never reported as unprocessed.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-bget-")
    _seed(ctx, name)

    keys = [{"ContentId": {"S": r[0]}, "TaskId": {"S": r[1]}} for r in _RECORDS]
    resp = ddb.batch_get_item(RequestItems={name: {"Keys": keys, "ConsistentRead": True}})
    assert resp["UnprocessedKeys"] == {}, (
        f"BatchGetItem left {resp['UnprocessedKeys']!r} unprocessed on a {len(keys)}-key request"
    )
    assert "ConsumedCapacity" not in resp, (
        f"BatchGetItem reported ConsumedCapacity {resp.get('ConsumedCapacity')!r} without "
        f"ReturnConsumedCapacity being requested"
    )
    items = resp["Responses"][name]
    assert len(items) == len(_RECORDS), (
        f"BatchGetItem returned {len(items)} items for {len(keys)} keys with nothing unprocessed"
    )
    got = {(i["ContentId"]["S"], i["TaskId"]["S"]): i for i in items}
    assert set(got) == {(r[0], r[1]) for r in _RECORDS}, (
        f"the resolved key set is {sorted(got)!r}, expected every seeded composite key"
    )
    for row in _RECORDS:
        assert got[(row[0], row[1])] == _item(row), (
            f"the item at ({row[0]!r}, {row[1]!r}) came back as {got[(row[0], row[1])]!r}, expected "
            f"{_item(row)!r}"
        )

    # A key whose partition exists but whose sort key does not must simply be ABSENT from Responses.
    bogus = {"ContentId": {"S": _RECORDS[0][0]}, "TaskId": {"S": "TASK999"}}
    partial = ddb.batch_get_item(RequestItems={name: {"Keys": [bogus, keys[0]],
                                                      "ConsistentRead": True}})
    returned = [(i["ContentId"]["S"], i["TaskId"]["S"]) for i in partial["Responses"][name]]
    assert returned == [(_RECORDS[0][0], _RECORDS[0][1])], (
        f"a batch of one real and one absent key resolved {returned!r}, expected only the real one "
        f"-- an absent item is omitted from Responses, never reported as unprocessed"
    )
    assert partial["UnprocessedKeys"] == {}, (
        f"the absent key was reported as unprocessed ({partial['UnprocessedKeys']!r}) rather than "
        f"simply missing from Responses"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
