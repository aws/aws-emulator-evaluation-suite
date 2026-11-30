"""ddb-wf-gsi-projection-all-round-trip."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-wf-gsi-projection-all-round-trip"
GROUP = "representation"
SERVICES = ["dynamodb"]


def _poll_until(probe, predicate, *, timeout_s=1200, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ProjectionType=ALL GSI added online via UpdateTable gets the same derived
    ARN, omitted NonKeyAttributes and zeroed throughput/size as one created with the table.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-gsial-")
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

    ddb.update_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"},
                              {"AttributeName": "workflowId", "AttributeType": "S"}],
        GlobalSecondaryIndexUpdates=[{
            "Create": {
                "IndexName": "WorkflowIndex",
                "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        }],
    )

    desc = _poll_until(
        lambda: ddb.describe_table(TableName=name)["Table"],
        lambda t: all(
            g.get("IndexStatus") == "ACTIVE" for g in (t.get("GlobalSecondaryIndexes") or [])
        ) and bool(t.get("GlobalSecondaryIndexes")),
        description=f"index on {name} ACTIVE",
    )
    gsis = desc.get("GlobalSecondaryIndexes") or []
    assert len(gsis) == 1, (
        f"expected exactly 1 GSI, got {len(gsis)}: {[g.get('IndexName') for g in gsis]!r}"
    )
    gsi = gsis[0]
    assert gsi["IndexName"] == "WorkflowIndex", (
        f"index name round-tripped as {gsi['IndexName']!r}, expected 'WorkflowIndex'"
    )
    assert gsi["KeySchema"] == [{"AttributeName": "workflowId", "KeyType": "HASH"}], (
        f"the index key schema is {gsi['KeySchema']!r}; a hash-only GSI must not acquire a RANGE key"
    )
    assert gsi["Projection"] == {"ProjectionType": "ALL"}, (
        f"Projection round-tripped as {gsi['Projection']!r} on an index added via UpdateTable: "
        f"ProjectionType=ALL must be reported with NO NonKeyAttributes key, same as at create time"
    )
    assert gsi["IndexStatus"] == "ACTIVE", (
        f"the index reports {gsi['IndexStatus']!r} after the online add settled, expected ACTIVE"
    )
    assert gsi["IndexArn"] == desc["TableArn"] + "/index/WorkflowIndex", (
        f"IndexArn {gsi['IndexArn']!r} is not derived from TableArn {desc['TableArn']!r} for an "
        f"index added online, not at create time"
    )
    ipt = gsi["ProvisionedThroughput"]
    assert (ipt["ReadCapacityUnits"], ipt["WriteCapacityUnits"]) == (0, 0), (
        f"the online-added index of an on-demand table reported throughput {ipt!r}, expected zeros"
    )
    assert (gsi["ItemCount"], gsi["IndexSizeBytes"]) == (0, 0), (
        f"a fresh online-added index reports ItemCount/IndexSizeBytes "
        f"{(gsi['ItemCount'], gsi['IndexSizeBytes'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
