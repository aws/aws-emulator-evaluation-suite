"""ddb-wf-warm-throughput-defaults-applied."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-wf-warm-throughput-defaults-applied"
GROUP = "representation"
SERVICES = ["dynamodb"]

# Online index creation takes about 9 min on AWS; the wait fits within the suite's 1800 s budget.
_BACKFILL_BUDGET_S = 1500
_DROP_SETTLE_S = 900


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A GlobalSecondaryIndex created by UpdateTable on an ACTIVE on-demand table reaches ACTIVE
    reporting the documented WarmThroughput default: 12000 read and 4000 write units per second, ACTIVE.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-warm-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: _drop(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})

    ddb.update_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "workflowId", "AttributeType": "S"}],
        GlobalSecondaryIndexUpdates=[{
            "Create": {
                "IndexName": "WorkflowIndex",
                "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        }],
    )

    left = ctx.time_left()
    wait_s = _BACKFILL_BUDGET_S if left is None else max(1.0, min(_BACKFILL_BUDGET_S, left - 60.0))
    gsi = _poll_until_active(ddb, name, wait_s)
    assert gsi is not None, (
        f"WorkflowIndex did not reach ACTIVE within {wait_s:.0f}s"
    )

    want = {"ReadUnitsPerSecond": 12000, "WriteUnitsPerSecond": 4000, "Status": "ACTIVE"}
    assert gsi.get("WarmThroughput") == want, (
        f"index {gsi.get('IndexName')!r}, added after the table was already ACTIVE, reports "
        f"WarmThroughput {gsi.get('WarmThroughput')!r} once ACTIVE; expected {want!r}"
    )


def _find_index(ddb, name: str) -> dict | None:
    desc = ddb.describe_table(TableName=name)["Table"]
    return next((i for i in desc.get("GlobalSecondaryIndexes", [])
                 if i["IndexName"] == "WorkflowIndex"), None)


def _poll_until_active(ddb, name: str, budget_s: float) -> dict | None:
    """The WorkflowIndex once it reports ACTIVE, or None if it never does within budget_s."""
    deadline = time.time() + budget_s
    while time.time() < deadline:
        gsi = _find_index(ddb, name)
        if gsi is not None and gsi.get("IndexStatus") == "ACTIVE":
            return gsi
        time.sleep(2)
    return None


def _drop(ddb, name: str) -> None:
    """A CREATING/UPDATING index refuses DeleteTable, so wait (bounded) for it to settle first."""
    _poll_until_active(ddb, name, _DROP_SETTLE_S)
    ddb.delete_table(TableName=name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
