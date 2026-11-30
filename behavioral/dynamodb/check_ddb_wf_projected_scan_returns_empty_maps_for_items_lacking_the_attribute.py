"""ddb-wf-projected-scan-returns-empty-maps-for-items-lacking-the-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-wf-projected-scan-returns-empty-maps-for-items-lacking-the-attribute"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: (id, timestamp, workflowId or None, status); the None item has no workflowId attribute at all.
_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
    ("web-004", "2024-01-15T13:05:00Z", None, "queued"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Scan projecting only `workflowId` still returns one row per item: an item lacking it comes back as an empty map, counted.

    A caller deriving distinct workflow ids from the projection must see that row, not lose it.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ProjectionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    rows: list[dict] = []
    counted = scanned = 0
    for page in ddb.get_paginator("scan").paginate(
            TableName=name, ProjectionExpression="workflowId", ConsistentRead=True):
        rows.extend(page["Items"])
        counted += page["Count"]
        scanned += page["ScannedCount"]

    assert counted == len(_ITEMS) and scanned == len(_ITEMS), (
        f"the projected scan reported Count={counted} ScannedCount={scanned}, expected both "
        f"{len(_ITEMS)}: a projection narrows attributes, never the item set"
    )
    assert len(rows) == len(_ITEMS), (
        f"the projected scan returned {len(rows)} rows, expected {len(_ITEMS)}, one per item"
    )
    empty = [r for r in rows if r == {}]
    want_empty = sum(1 for _i, _t, w, _s in _ITEMS if w is None)
    assert len(empty) == want_empty, (
        f"{len(empty)} rows came back as an empty map, expected {want_empty}: the item without "
        f"workflowId must be returned as {{}}, not dropped and not given a NULL; rows {rows!r}"
    )
    shapes = sorted(sorted(r) for r in rows if r)
    assert shapes == [["workflowId"]] * (len(_ITEMS) - want_empty), (
        f"the non-empty rows carry {shapes!r}; each must carry exactly workflowId, with the key "
        f"attributes withheld"
    )
    counts: dict[str, int] = {}
    for row in rows:
        if row:
            counts[row["workflowId"]["S"]] = counts.get(row["workflowId"]["S"], 0) + 1
    want: dict[str, int] = {}
    for _i, _t, workflow, _s in _ITEMS:
        if workflow is not None:
            want[workflow] = want.get(workflow, 0) + 1
    assert counts == want, (
        f"the multiplicity derived from the projection is {counts!r}, expected {want!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-sparse-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item_id, stamp, workflow, status in _ITEMS:
        item = {"id": {"S": item_id}, "timestamp": {"S": stamp}, "status": {"S": status}}
        if workflow is not None:
            item["workflowId"] = {"S": workflow}
        ddb.put_item(TableName=name, Item=item)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
