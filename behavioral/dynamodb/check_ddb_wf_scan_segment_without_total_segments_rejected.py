"""ddb-wf-scan-segment-without-total-segments-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-scan-segment-without-total-segments-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]
_INDEX = "WorkflowIndex"

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A parallel Scan naming Segment without TotalSegments is rejected on a global secondary
    index exactly as it is on the base table; supplying both, or neither, partitions it correctly.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    ids = sorted(item_id for item_id, _stamp, _workflow, _status in _ITEMS)
    visible = _poll_index_visible(ddb, name, len(_ITEMS))
    assert sorted(i["id"]["S"] for i in visible) == ids, (
        f"the GSI listed {sorted(i['id']['S'] for i in visible)!r} within the poll budget, "
        f"expected {ids!r}; the rejection below would not be about a disrupted index"
    )

    # Positive control: both parameters together partition the index exactly, as on the base table.
    seen: list[str] = []
    for segment in range(2):
        page = ddb.scan(TableName=name, IndexName=_INDEX, Segment=segment, TotalSegments=2)
        seen.extend(i["id"]["S"] for i in page["Items"])
    assert sorted(seen) == ids, (
        f"the two-segment index control read {sorted(seen)!r}, expected every seeded id exactly once"
    )

    # Break exactly one thing: name Segment on the index scan without its required partner.
    code, message = _error_code(lambda: ddb.scan(TableName=name, IndexName=_INDEX, Segment=0))
    want = (
        "ValidationException",
        "The TotalSegments parameter is required but was not present in the request when "
        "Segment parameter is present",
    )
    assert (code, message) == want, (
        f"GSI Scan with Segment and no TotalSegments answered {(code, message)!r}, expected {want!r}"
    )

    # Beat 6: the identical well-formed call still partitions the index, unharmed by the refusal.
    again: list[str] = []
    for segment in range(2):
        page = ddb.scan(TableName=name, IndexName=_INDEX, Segment=segment, TotalSegments=2)
        again.extend(i["id"]["S"] for i in page["Items"])
    assert sorted(again) == ids, (
        f"the two-segment index control read {sorted(again)!r} after the rejection, expected {ids!r}"
    )

    # The independent terminal read: an unsegmented index scan, a different shape of call entirely.
    plain = _index_scan_all(ddb, name)
    assert sorted(i["id"]["S"] for i in plain) == ids, (
        f"the unsegmented index scan read {sorted(i['id']['S'] for i in plain)!r}, expected {ids!r}"
    )


def _error_code(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _index_scan_all(ddb, table: str) -> list:
    """Every item the GSI lists, across all pages."""
    items: list = []
    for page in ddb.get_paginator("scan").paginate(TableName=table, IndexName=_INDEX):
        items.extend(page["Items"])
    return items


def _poll_index_visible(ddb, table: str, want: int, deadline_s: float = 60.0) -> list:
    """The GSI's items, polled until eventual consistency has caught up to *want* rows."""
    import time

    deadline = time.time() + deadline_s
    items: list = []
    while True:
        items = _index_scan_all(ddb, table)
        if len(items) >= want or time.time() > deadline:
            return items
        time.sleep(1)


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-seg-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"},
                              {"AttributeName": "workflowId", "AttributeType": "S"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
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
