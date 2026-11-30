"""ddb-gsi-two-indexes-share-one-attribute-in-different-roles."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-two-indexes-share-one-attribute-in-different-roles"
GROUP = "representation"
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

#: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description). Chosen so a
#: single CreationTime value and a single TaskStatus value each have a known HASH-role query answer,
#: and so TaskStatus and CreationTime each have a RANGE-role value strictly above the others under
#: one partition.
_ROWS = (
    ("RC1", "RT1", "MID", 100, "userA", "P1", "role probe 1"),
    ("RC2", "RT2", "MID", 500, "userA", "P1", "role probe 2"),
    ("RC3", "RT3", "AAA", 900, "userA", "P1", "role probe 3"),
    ("RC4", "RT4", "ZZZ", 999, "userA", "P1", "role probe 4"),
)


@tags("axis:happy-path", "cap:c2", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A KeyConditionExpression operator is legal or refused by the attribute's role IN THAT INDEX,
    not by its name: CreationTime demands equality where it is a HASH key and accepts a comparison
    where a different index holds it as the RANGE key, and the same holds for TaskStatus.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-role-")
    _seed(ctx, name)
    arrived_ct = _poll_index_count(ctx, name, "CreationTime", len(_ROWS))
    assert arrived_ct == len(_ROWS), (
        f"the CreationTime index held {arrived_ct!r} of {len(_ROWS)} rows; nothing below grades "
        f"until it drains"
    )
    arrived_tsct = _poll_index_count(ctx, name, "TaskStatus_CreationTime", len(_ROWS))
    assert arrived_tsct == len(_ROWS), (
        f"the TaskStatus_CreationTime index held {arrived_tsct!r} of {len(_ROWS)} rows; nothing "
        f"below grades until it drains"
    )

    # CreationTime is the sole HASH key of "CreationTime": equality resolves it.
    hash_ok = ddb.query(TableName=name, IndexName="CreationTime",
                        KeyConditionExpression="CreationTime = :v",
                        ExpressionAttributeValues={":v": {"N": "100"}})
    assert [i["ContentId"]["S"] for i in hash_ok["Items"]] == ["RC1"], (
        f"equality on the CreationTime index's own HASH key returned "
        f"{[i['ContentId']['S'] for i in hash_ok['Items']]!r}, expected ['RC1']"
    )
    # Break exactly the operator: a comparison where only equality is legal on a HASH key.
    code, message = _error(lambda: ddb.query(
        TableName=name, IndexName="CreationTime",
        KeyConditionExpression="CreationTime > :v",
        ExpressionAttributeValues={":v": {"N": "100"}}))
    assert (code, message) == ("ValidationException", "Query key condition not supported"), (
        f"a comparison operator on CreationTime, which is a HASH key on this index, raised "
        f"{(code, message)!r}, expected ('ValidationException', 'Query key condition not "
        f"supported')"
    )
    # The same attribute, as the RANGE key of a different index, accepts that very operator.
    range_ok = ddb.query(TableName=name, IndexName="TaskStatus_CreationTime",
                        KeyConditionExpression="TaskStatus = :st AND CreationTime > :v",
                        ExpressionAttributeValues={":st": {"S": "MID"}, ":v": {"N": "100"}})
    assert [i["ContentId"]["S"] for i in range_ok["Items"]] == ["RC2"], (
        f"'TaskStatus = MID AND CreationTime > 100' on TaskStatus_CreationTime, where CreationTime "
        f"is the RANGE key, returned {[i['ContentId']['S'] for i in range_ok['Items']]!r}, expected "
        f"['RC2'] -- the same operator real AWS just refused on CreationTime's HASH role"
    )

    # TaskStatus is the HASH key of "TaskStatus_CreationTime": a comparison there is refused too.
    code2, message2 = _error(lambda: ddb.query(
        TableName=name, IndexName="TaskStatus_CreationTime",
        KeyConditionExpression="TaskStatus > :v",
        ExpressionAttributeValues={":v": {"S": "AAA"}}))
    assert (code2, message2) == ("ValidationException", "Query key condition not supported"), (
        f"a comparison operator on TaskStatus, which is a HASH key on this index, raised "
        f"{(code2, message2)!r}, expected ('ValidationException', 'Query key condition not "
        f"supported')"
    )
    # The same attribute, as the RANGE key of yet another index, accepts that operator.
    range_ok2 = ddb.query(TableName=name, IndexName="AssignedTo_TaskStatus",
                         KeyConditionExpression="AssignedTo = :who AND TaskStatus > :v",
                         ExpressionAttributeValues={":who": {"S": "userA"}, ":v": {"S": "MID"}})
    assert [i["ContentId"]["S"] for i in range_ok2["Items"]] == ["RC4"], (
        f"'AssignedTo = userA AND TaskStatus > MID' on AssignedTo_TaskStatus, where TaskStatus is "
        f"the RANGE key, returned {[i['ContentId']['S'] for i in range_ok2['Items']]!r}, expected "
        f"['RC4'] -- the same operator real AWS just refused on TaskStatus's HASH role"
    )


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


def _item(row) -> dict:
    content_id, task_id, status, created, who, priority, description = row
    return {"ContentId": {"S": content_id}, "TaskId": {"S": task_id},
            "TaskStatus": {"S": status}, "CreationTime": {"N": str(created)},
            "AssignedTo": {"S": who}, "Priority": {"S": priority},
            "Description": {"S": description}}


def _seed(ctx, table: str, rows=_ROWS) -> None:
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
    """PAGINATED count. A single Select=COUNT scan reports one page, not the table."""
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


def _error(fn) -> tuple:
    """The AWS (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
