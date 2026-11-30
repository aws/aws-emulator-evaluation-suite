"""ddb-wf-sparse-gsi-never-indexes-items-without-the-index-key."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-wf-sparse-gsi-never-indexes-items-without-the-index-key"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)

#: The absence window. A GSI is written asynchronously, so an item's non-arrival is only evidence
#: once a LATER item has arrived and the index has been observed to be draining.
_ABSENCE_ROUNDS = 5


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An item lacking the GSI partition-key attribute never reaches the index, while siblings do.

    Seeded and later items arriving first make the absence evidence rather than a race.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    # Positive control FIRST: prove the index is live and draining before opening the window.
    indexed = _poll_index(ctx, name, len(_ITEMS))
    assert indexed == len(_ITEMS), (
        f"the index held {indexed!r} of {len(_ITEMS)} seeded items; without a proven-live index an "
        f"absence below would grade nothing"
    )

    ddb.put_item(TableName=name, Item={"id": {"S": "web-004"},
                                       "timestamp": {"S": "2024-01-16T00:00:00Z"},
                                       "status": {"S": "queued"}})
    base = 0
    for page in ddb.get_paginator("scan").paginate(TableName=name, Select="COUNT",
                                                   ConsistentRead=True):
        base += page["Count"]
    assert base == len(_ITEMS) + 1, (
        f"the base table holds {base!r} items after the unindexed write, expected "
        f"{len(_ITEMS) + 1} -- the item must exist in the table it was written to"
    )

    # A second INDEXED write, so the index is observed to keep draining during the window.
    ddb.put_item(TableName=name, Item={"id": {"S": "web-005"},
                                       "timestamp": {"S": "2024-01-16T01:00:00Z"},
                                       "workflowId": {"S": "wf-gamma"},
                                       "status": {"S": "queued"}})
    arrived = _poll_index(ctx, name, len(_ITEMS) + 1)
    assert arrived == len(_ITEMS) + 1, (
        f"the LATER indexed write never reached the index ({arrived!r} items); the index stopped "
        f"draining, so nothing below is evidence"
    )

    for round_no in range(_ABSENCE_ROUNDS):
        ids = _index_ids(ctx, name)
        assert "web-004" not in ids, (
            f"round {round_no}: the unindexed item 'web-004' appeared in the index alongside "
            f"{sorted(ids)!r} -- an item missing the index partition key must never be indexed"
        )
        assert ids == {i for i, _t, _w, _s in _ITEMS} | {"web-005"}, (
            f"round {round_no}: the index holds {sorted(ids)!r}, expected exactly the items that "
            f"carry a workflowId"
        )
        time.sleep(2.0)

    # And the repair closes the loop: giving the item a workflowId DOES index it.
    ddb.put_item(TableName=name, Item={"id": {"S": "web-004"},
                                       "timestamp": {"S": "2024-01-16T00:00:00Z"},
                                       "workflowId": {"S": "wf-delta"},
                                       "status": {"S": "queued"}})
    repaired = _poll_index(ctx, name, len(_ITEMS) + 2)
    assert repaired == len(_ITEMS) + 2, (
        f"after adding workflowId the index holds {repaired!r} items, expected "
        f"{len(_ITEMS) + 2} -- without this the absence above could be a broken index rather than "
        f"a sparse one"
    )
    assert "web-004" in _index_ids(ctx, name), (
        f"'web-004' is still absent from the index after acquiring a workflowId: the index holds "
        f"{sorted(_index_ids(ctx, name))!r}"
    )


def _index_ids(ctx, table: str) -> set:
    ids = set()
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, IndexName="WorkflowIndex"):
        ids |= {i["id"]["S"] for i in page["Items"]}
    return ids


def _poll_index(ctx, table: str, want: int) -> int:
    deadline = time.monotonic() + 120.0
    last = -1
    while time.monotonic() < deadline:
        last = len(_index_ids(ctx, table))
        if last == want:
            return last
        time.sleep(2.0)
    return last


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-sprs-")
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
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
