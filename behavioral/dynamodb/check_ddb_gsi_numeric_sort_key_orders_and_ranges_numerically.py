"""ddb-gsi-numeric-sort-key-orders-and-ranges-numerically."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-numeric-sort-key-orders-and-ranges-numerically"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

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
    """A GSI numeric sort key orders ascending and descending, and range-filters with BETWEEN and
    `>`, by numeric value rather than lexicographically, on CreationTime values where the two
    orders disagree.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-num-")
    # A seed chosen so numeric and lexicographic order DISAGREE, under one index partition.
    rows = (
        ("CONT101", "TASK101", "BLOCKED", 9, "user1@example.com", "HIGH", "nine"),
        ("CONT102", "TASK102", "BLOCKED", 100, "user1@example.com", "HIGH", "one hundred"),
        ("CONT103", "TASK103", "BLOCKED", 1000, "user1@example.com", "HIGH", "one thousand"),
    )
    _seed(ctx, name, rows)
    arrived = _poll_index_count(ctx, name, "TaskStatus_CreationTime", len(rows))
    assert arrived == len(rows), (
        f"the index held {arrived!r} of {len(rows)} rows; without them indexed nothing below grades"
    )

    ascending = ddb.query(
        TableName=name, IndexName="TaskStatus_CreationTime", ScanIndexForward=True,
        KeyConditionExpression="TaskStatus = :s",
        ExpressionAttributeValues={":s": {"S": "BLOCKED"}})
    order = [int(i["CreationTime"]["N"]) for i in ascending["Items"]]
    assert order == [9, 100, 1000], (
        f"ascending order on the numeric sort key is {order!r}, expected [9, 100, 1000]; the "
        f"lexicographic answer would be [100, 1000, 9]"
    )
    descending = ddb.query(
        TableName=name, IndexName="TaskStatus_CreationTime", ScanIndexForward=False,
        KeyConditionExpression="TaskStatus = :s",
        ExpressionAttributeValues={":s": {"S": "BLOCKED"}})
    assert [int(i["CreationTime"]["N"]) for i in descending["Items"]] == [1000, 100, 9], (
        f"descending order is {[int(i['CreationTime']['N']) for i in descending['Items']]!r}, "
        f"expected [1000, 100, 9]"
    )

    ranged = ddb.query(
        TableName=name, IndexName="TaskStatus_CreationTime",
        KeyConditionExpression="TaskStatus = :s AND CreationTime BETWEEN :lo AND :hi",
        ExpressionAttributeValues={":s": {"S": "BLOCKED"}, ":lo": {"N": "10"},
                                   ":hi": {"N": "999"}})
    assert [int(i["CreationTime"]["N"]) for i in ranged["Items"]] == [100], (
        f"BETWEEN 10 AND 999 selected {[int(i['CreationTime']['N']) for i in ranged['Items']]!r}, "
        f"expected [100] -- a string comparator would admit 1000 as well"
    )
    above = ddb.query(
        TableName=name, IndexName="TaskStatus_CreationTime",
        KeyConditionExpression="TaskStatus = :s AND CreationTime > :lo",
        ExpressionAttributeValues={":s": {"S": "BLOCKED"}, ":lo": {"N": "99"}})
    assert sorted(int(i["CreationTime"]["N"]) for i in above["Items"]) == [100, 1000], (
        f"> 99 selected {sorted(int(i['CreationTime']['N']) for i in above['Items'])!r}, expected "
        f"[100, 1000]; lexicographically \"9\" exceeds \"99\" and 1000 does not"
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


def _seed(ctx, table: str, rows) -> None:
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
