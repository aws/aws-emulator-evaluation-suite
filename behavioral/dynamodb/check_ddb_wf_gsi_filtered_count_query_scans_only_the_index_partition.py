"""ddb-wf-gsi-filtered-count-query-scans-only-the-index-partition."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-wf-gsi-filtered-count-query-scans-only-the-index-partition"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
    ("web-004", "2024-01-15T13:15:00Z", "wf-alpha", "failed"),
)
_INDEX = "WorkflowIndex"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Select=COUNT GSI query for wf-alpha filtered on status reports ScannedCount 3 (the partition) and Count 2.

    The key condition bounds what is read and the filter what is counted, so neither number is the table's size.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    alpha = [i for i, _t, w, _s in _ITEMS if w == "wf-alpha"]
    done = [i for i, _t, w, s in _ITEMS if w == "wf-alpha" and s == "completed"]
    assert len(done) < len(alpha) < len(_ITEMS), f"the seed cannot separate the three counts: {_ITEMS!r}"

    _poll_count(ddb, name, len(alpha))
    resp = ddb.query(
        TableName=name, IndexName=_INDEX, Select="COUNT",
        KeyConditionExpression="workflowId = :w", FilterExpression="#s = :want",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}, ":want": {"S": "completed"}},
    )
    assert resp["ScannedCount"] == len(alpha), (
        f"ScannedCount is {resp['ScannedCount']!r}, expected {len(alpha)}: a query reads only the "
        f"wf-alpha index partition, not the {len(_ITEMS)}-item table"
    )
    assert resp["Count"] == len(done), (
        f"Count is {resp['Count']!r}, expected {len(done)} completed wf-alpha items"
    )
    assert "Items" not in resp, f"Select=COUNT returned Items {resp.get('Items')!r}"

    items = ddb.query(
        TableName=name, IndexName=_INDEX,
        KeyConditionExpression="workflowId = :w", FilterExpression="#s = :want",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}, ":want": {"S": "completed"}},
    )["Items"]
    assert sorted(i["id"]["S"] for i in items) == sorted(done), (
        f"the item-returning query matched {sorted(i['id']['S'] for i in items)!r}, expected {sorted(done)!r}"
    )


def _poll_count(ddb, table: str, want: int, timeout_s: float = 120.0) -> None:
    """Wait for the wf-alpha index partition to hold ``want`` entries (GSI propagation); raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = ddb.query(TableName=table, IndexName=_INDEX, Select="COUNT",
                         KeyConditionExpression="workflowId = :w",
                         ExpressionAttributeValues={":w": {"S": "wf-alpha"}})["Count"]
        if last == want:
            return
        time.sleep(2.0)
    raise AssertionError(f"wf-alpha held {last!r} index entries after {timeout_s}s, expected {want}")


def _seed(ctx) -> str:
    """A fresh table with a WorkflowIndex GSI (ALL projection), seeded with four items."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-gcnt-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"},
                              {"AttributeName": "workflowId", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=name, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
