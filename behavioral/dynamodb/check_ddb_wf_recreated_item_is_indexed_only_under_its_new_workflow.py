"""ddb-wf-recreated-item-is-indexed-only-under-its-new-workflow."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-wf-recreated-item-is-indexed-only-under-its-new-workflow"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)
_INDEX = "WorkflowIndex"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An item deleted and re-put under the same key with a new workflowId is indexed only under the new one.

    The index converges to the new projection: no stale entry survives under the old workflow and the new status is served.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    key = {"id": {"S": "web-001"}, "timestamp": {"S": "2024-01-15T10:00:00Z"}}

    _poll_until(lambda: _index_ids(ddb, name, "wf-alpha"), ["web-001", "web-003"],
                "both seeded wf-alpha items are indexed")
    ddb.delete_item(TableName=name, Key=key)
    ddb.put_item(TableName=name, Item={**key, "workflowId": {"S": "wf-beta"},
                                       "status": {"S": "processing"}})

    base = ddb.get_item(TableName=name, Key=key, ConsistentRead=True).get("Item")
    assert base == {**key, "workflowId": {"S": "wf-beta"}, "status": {"S": "processing"}}, (
        f"the base table returns {base!r} for the re-put key, expected the new wf-beta item"
    )
    _poll_until(lambda: _index_ids(ddb, name, "wf-beta"), ["web-001", "web-002"],
                "the re-put item is indexed under wf-beta")
    alpha = _poll_until(lambda: _index_ids(ddb, name, "wf-alpha"), ["web-003"],
                        "the old wf-alpha entry of the re-put item is withdrawn")
    assert alpha == ["web-003"], f"wf-alpha holds {alpha!r}, expected only web-003"

    beta = ddb.query(TableName=name, IndexName=_INDEX, KeyConditionExpression="workflowId = :w",
                     ExpressionAttributeValues={":w": {"S": "wf-beta"}})["Items"]
    entry = next(i for i in beta if i["id"]["S"] == "web-001")
    assert entry["status"] == {"S": "processing"}, (
        f"the index serves status {entry['status']!r} for the re-put item, expected the new "
        f"'processing', not the deleted item's 'completed'"
    )
    total = ddb.scan(TableName=name, IndexName=_INDEX, Select="COUNT")["Count"]
    assert total == len(_ITEMS), (
        f"the index holds {total!r} entries, expected {len(_ITEMS)}: one per base item"
    )


def _index_ids(ddb, table: str, workflow: str) -> list:
    """The sorted ids the index holds under one workflowId, across every page."""
    ids, kwargs = [], {"TableName": table, "IndexName": _INDEX,
                       "KeyConditionExpression": "workflowId = :w",
                       "ExpressionAttributeValues": {":w": {"S": workflow}}}
    while True:
        resp = ddb.query(**kwargs)
        ids.extend(i["id"]["S"] for i in resp["Items"])
        if "LastEvaluatedKey" not in resp:
            return sorted(ids)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _poll_until(probe, want, description: str, timeout_s: float = 120.0):
    """Poll probe() until it returns ``want``, for GSI propagation; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last == want:
            return last
        time.sleep(2.0)
    raise AssertionError(f"{description}: expected {want!r} within {timeout_s}s, last saw {last!r}")


def _seed(ctx) -> str:
    """A fresh table with a WorkflowIndex GSI (ALL projection), seeded with three items."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-rec-")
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
