"""ddb-gsi-scan-pagination-follows-the-composite-last-evaluated-key."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-gsi-scan-pagination-follows-the-composite-last-evaluated-key"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: The seeded estate: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority,
#: Description). CreationTime values are distinct epoch-millis, so the numeric sort key is
#: observable.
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

#: The table's six indexes, in declaration order: (name, hash key, range key or None).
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
    """A Limit=7 Scan of twenty items takes three pages; every LastEvaluatedKey is exactly the last item's
    ContentId and TaskId, and following the keys returns each item once, so a partition-only token fails.
    """
    ddb = ctx.client("dynamodb")
    name = _create_table(ctx, "sim2real-ddbgsi-page-")
    _seed(ctx, name)
    limit = 7

    seen, tokens, page_counts = [], [], []
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, Limit=limit, **extra, ConsistentRead=True)
        page_counts.append(page["Count"])
        assert page["Count"] <= limit, (
            f"page {len(page_counts)} returned {page['Count']!r} items under Limit={limit}"
        )
        last_key = None
        for item in page["Items"]:
            seen.append((item["ContentId"]["S"], item["TaskId"]["S"]))
            last_key = (item["ContentId"]["S"], item["TaskId"]["S"])
        start = page.get("LastEvaluatedKey")
        if not start:
            break
        tokens.append((dict(start), last_key))
        assert len(page_counts) <= len(_RECORDS), (
            f"paging did not terminate: page counts so far {page_counts!r}"
        )

    expected_pages = -(-len(_RECORDS) // limit)
    assert len(page_counts) == expected_pages, (
        f"a Limit={limit} walk of {len(_RECORDS)} items took {len(page_counts)} pages "
        f"({page_counts!r}), expected {expected_pages}"
    )
    assert sum(page_counts) == len(_RECORDS), (
        f"the pages returned {sum(page_counts)} items in total, expected {len(_RECORDS)}"
    )
    assert sorted(seen) == sorted((r[0], r[1]) for r in _RECORDS), (
        f"the paged walk collected {sorted(seen)!r}, expected every seeded key exactly once"
    )
    assert len(set(seen)) == len(seen), (
        f"the paged walk returned a key twice: {sorted(seen)!r}"
    )
    for token, last_key in tokens:
        assert sorted(token) == ["ContentId", "TaskId"], (
            f"LastEvaluatedKey is {token!r}; on a composite-key table it must name BOTH key "
            f"attributes and nothing else, or it cannot be fed back as an ExclusiveStartKey"
        )
        assert (token["ContentId"]["S"], token["TaskId"]["S"]) == last_key, (
            f"LastEvaluatedKey {token!r} does not name the last item the page returned "
            f"({last_key!r})"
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
