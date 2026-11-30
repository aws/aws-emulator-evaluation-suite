"""ddb-wf-transact-write-items-seeds-the-same-estate-as-batch-write."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-transact-write-items-seeds-the-same-estate-as-batch-write"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TransactWriteItems and BatchWriteItem leave two tables holding the identical seeded state.

    A transactional write has its own item-collection path; it must converge on the same items,
    compared item by item, as a batched write of the identical rows.
    """
    ddb = ctx.client("dynamodb")
    batched = _table(ctx, "sim2real-ddbwf-txb-")
    transacted = _table(ctx, "sim2real-ddbwf-txt-")

    ddb.batch_write_item(RequestItems={batched: [
        {"PutRequest": {"Item": _item(row)}} for row in _ITEMS]})
    resp = ddb.transact_write_items(TransactItems=[
        {"Put": {"TableName": transacted, "Item": _item(row)}} for row in _ITEMS])
    assert "ConsumedCapacity" not in resp, (
        f"TransactWriteItems reported ConsumedCapacity {resp.get('ConsumedCapacity')!r} without "
        f"ReturnConsumedCapacity being requested"
    )

    left = _read_all(ctx, batched)
    right = _read_all(ctx, transacted)
    assert len(left) == len(_ITEMS), (
        f"the BatchWriteItem table holds {len(left)} items, expected {len(_ITEMS)}"
    )
    assert right == left, (
        f"the TransactWriteItems table holds {right!r} while BatchWriteItem produced {left!r}; two "
        f"write routes to the same declared state must be indistinguishable afterwards"
    )
    want = {(i, t): (w, s) for i, t, w, s in _ITEMS}
    assert right == want, (
        f"the transacted state is {right!r}, expected {want!r}"
    )


def _item(row) -> dict:
    item_id, stamp, workflow, status = row
    return {"id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status}}


def _table(ctx, prefix: str) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(prefix)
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
    return name


def _read_all(ctx, table: str) -> dict:
    """Every item as {(id, timestamp): (workflowId, status)}, paginated."""
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[(item["id"]["S"], item["timestamp"]["S"])] = (
                item["workflowId"]["S"], item["status"]["S"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
