"""ddb-gsi-scan-total-segments-above-one-million-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-scan-total-segments-above-one-million-rejected"
GROUP = "negative-classes"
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


_MAX_TOTAL_SEGMENTS = 1000000
_OVER_EXPECTED = (
    "1 validation error detected: Value at 'TotalSegments' failed to satisfy constraint: "
    f"Member must have value less than or equal to {_MAX_TOTAL_SEGMENTS}"
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Scan with TotalSegments one above the documented 1,000,000 maximum is refused, while exactly 1,000,000 is accepted.

    A target that accepts any segment count hides a caller's misconfigured parallel scan.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Scan.html
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-segmax-")
    _seed(ctx, name)
    want = {(r[0], r[1]) for r in _RECORDS}

    single = _keys(ddb.scan(TableName=name, Segment=0, TotalSegments=1, ConsistentRead=True))
    assert single == want, (
        f"TotalSegments=1 returned {len(single)} of {len(want)} items; one segment is the whole table"
    )
    top = ddb.scan(TableName=name, Segment=_MAX_TOTAL_SEGMENTS - 1,
                   TotalSegments=_MAX_TOTAL_SEGMENTS, ConsistentRead=True)
    assert _keys(top) <= want and top["Count"] == len(top["Items"]), (
        f"the last segment of {_MAX_TOTAL_SEGMENTS} returned Count {top['Count']!r} with "
        f"{len(top['Items'])} items, expected a subset of the seeded keys"
    )

    got = _error(lambda: ddb.scan(TableName=name, Segment=0, TotalSegments=_MAX_TOTAL_SEGMENTS + 1,
                                  ConsistentRead=True))
    assert got == ("ValidationException", _OVER_EXPECTED), (
        f"TotalSegments={_MAX_TOTAL_SEGMENTS + 1} answered {got!r}, expected "
        f"{('ValidationException', _OVER_EXPECTED)!r}"
    )

    again = _keys(ddb.scan(TableName=name, Segment=0, TotalSegments=_MAX_TOTAL_SEGMENTS,
                           ConsistentRead=True))
    assert again <= want, f"segment 0 of {_MAX_TOTAL_SEGMENTS} returned keys outside the table: {again!r}"


def _keys(page) -> set:
    return {(i["ContentId"]["S"], i["TaskId"]["S"]) for i in page["Items"]}


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
