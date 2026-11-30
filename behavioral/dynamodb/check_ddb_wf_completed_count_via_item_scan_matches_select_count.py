"""ddb-wf-completed-count-via-item-scan-matches-select-count."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-completed-count-via-item-scan-matches-select-count"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A filtered Scan with Select=COUNT and one returning items agree on Count and ScannedCount.

    Both are evaluations of one FilterExpression, so a separate count shortcut would diverge.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    kwargs = {
        "FilterExpression": "#s = :want",
        "ExpressionAttributeNames": {"#s": "status"},
        "ExpressionAttributeValues": {":want": {"S": "completed"}},
    }

    counted = ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True, **kwargs)
    items, scanned = [], 0
    for page in ddb.get_paginator("scan").paginate(TableName=name, ConsistentRead=True,
                                                   Select="ALL_ATTRIBUTES", **kwargs):
        items.extend(page["Items"])
        scanned += page["ScannedCount"]

    assert len(items) == counted["Count"], (
        f"the item route returned {len(items)} matching items while Select=COUNT reported "
        f"{counted['Count']!r}; the two routes evaluate one filter and must agree"
    )
    assert scanned == counted["ScannedCount"], (
        f"the item route examined {scanned} items while Select=COUNT reported ScannedCount "
        f"{counted['ScannedCount']!r}; both must count the whole table"
    )
    want = sorted(i for i, _t, _w, s in _ITEMS if s == "completed")
    assert sorted(i["id"]["S"] for i in items) == want, (
        f"the item route matched {sorted(i['id']['S'] for i in items)!r}, expected {want!r}"
    )
    for item in items:
        assert item["status"]["S"] == "completed", (
            f"item {item['id']['S']!r} came back with status {item['status']['S']!r} through a "
            f"filter for 'completed'"
        )


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-two-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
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
