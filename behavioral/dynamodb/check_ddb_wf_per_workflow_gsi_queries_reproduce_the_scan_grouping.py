"""ddb-wf-per-workflow-gsi-queries-reproduce-the-scan-grouping."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-per-workflow-gsi-queries-reproduce-the-scan-grouping"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Grouping by workflow via Scan equals one GSI Query per workflow, with differing ScannedCount.

    A key-condition Query examines only its own partition, so its ScannedCount equals its Count.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    scanned: dict[str, int] = {}
    scanned_examined = 0
    for page in ddb.get_paginator("scan").paginate(TableName=name,
                                                   ProjectionExpression="workflowId", ConsistentRead=True):
        scanned_examined += page["ScannedCount"]
        for row in page["Items"]:
            scanned[row["workflowId"]["S"]] = scanned.get(row["workflowId"]["S"], 0) + 1
    assert scanned_examined == len(_ITEMS), (
        f"the scan route examined {scanned_examined} items, expected {len(_ITEMS)}"
    )

    queried: dict[str, int] = {}
    for workflow in sorted(scanned):
        page = ddb.query(TableName=name, IndexName="WorkflowIndex",
                         KeyConditionExpression="workflowId = :w",
                         ExpressionAttributeValues={":w": {"S": workflow}})
        queried[workflow] = page["Count"]
        assert page["ScannedCount"] == page["Count"], (
            f"the Query for workflow {workflow!r} examined {page['ScannedCount']!r} items to "
            f"return {page['Count']!r}; a key-condition query must touch only its own partition"
        )
        assert page["ScannedCount"] < len(_ITEMS) or page["Count"] == len(_ITEMS), (
            f"the Query for {workflow!r} examined the whole {len(_ITEMS)}-item table "
            f"({page['ScannedCount']!r}) while returning only {page['Count']!r} items"
        )

    assert queried == scanned, (
        f"the per-workflow Query grouping is {queried!r} and the scan grouping is {scanned!r}; two "
        f"routes to one grouping must agree"
    )
    want: dict[str, int] = {}
    for _i, _t, workflow, _s in _ITEMS:
        want[workflow] = want.get(workflow, 0) + 1
    assert queried == want, f"the grouping is {queried!r}, expected {want!r}"


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-grp-")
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
            "IndexName": "WorkflowIndex",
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
    _poll_index(ctx, name, "WorkflowIndex", len(_ITEMS))
    return name


def _poll_index(ctx, table: str, index: str, want: int) -> None:
    import time

    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        last = ctx.client("dynamodb").scan(TableName=table, IndexName=index,
                                          Select="COUNT")["Count"]
        if last == want:
            return
        time.sleep(2.0)
    raise AssertionError(f"index {index!r} held {last!r} items, expected {want} within 120s")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
