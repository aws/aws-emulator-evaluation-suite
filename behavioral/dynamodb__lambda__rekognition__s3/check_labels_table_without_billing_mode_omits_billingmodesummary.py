"""labels-table-without-billing-mode-omits-billingmodesummary."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "labels-table-without-billing-mode-omits-billingmodesummary"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table created with ProvisionedThroughput and no BillingMode has NO BillingModeSummary key at
    all, while an on-demand sibling carries one and reports zero capacity units — the omission is what
    tells a reader the table will throttle rather than auto-scale.
    """
    ddb = ctx.client("dynamodb")

    provisioned = ctx.unique_name("sim2real-scn-labels-")
    ddb.create_table(
        TableName=provisioned,
        AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=provisioned))
    desc = _active(ddb, provisioned)

    assert "BillingModeSummary" not in desc, (
        f"a table created with ProvisionedThroughput and no BillingMode omits BillingModeSummary "
        f"entirely; DescribeTable returned the keys {sorted(desc)!r}"
    )
    throughput = desc["ProvisionedThroughput"]
    assert (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"]) == (5, 5), (
        f"the declared 5/5 capacity must survive; got "
        f"{(throughput['ReadCapacityUnits'], throughput['WriteCapacityUnits'])!r}"
    )
    assert throughput["NumberOfDecreasesToday"] == 0, (
        f"a service-maintained counter is applied at create and reads 0, not absent; got "
        f"{throughput!r}"
    )
    assert [k["AttributeName"] for k in desc["KeySchema"]] == ["image_name"], (
        f"the declared partition key must survive; got {desc['KeySchema']!r}"
    )
    assert [k["KeyType"] for k in desc["KeySchema"]] == ["HASH"], (
        f"a single-attribute key schema is HASH only; got {desc['KeySchema']!r}"
    )
    assert desc["DeletionProtectionEnabled"] is False, (
        f"DeletionProtectionEnabled was omitted, so the documented default false is APPLIED rather "
        f"than absent; got {desc.get('DeletionProtectionEnabled')!r}"
    )
    assert "GlobalSecondaryIndexes" not in desc, (
        f"no GSI was declared, so the key is absent rather than an empty list; got "
        f"{sorted(desc)!r}"
    )
    assert "StreamSpecification" not in desc, (
        f"no stream was declared, so the key is absent; got {sorted(desc)!r}"
    )

    # The counterfactual: an on-demand table DOES carry the summary, with zeroed capacity.
    on_demand = ctx.unique_name("sim2real-scn-labels-od-")
    ddb.create_table(
        TableName=on_demand,
        AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=on_demand))
    od = _active(ddb, on_demand)

    assert od["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
        f"an on-demand table reports its billing mode in the summary; got "
        f"{od.get('BillingModeSummary')!r}"
    )
    assert (od["ProvisionedThroughput"]["ReadCapacityUnits"],
            od["ProvisionedThroughput"]["WriteCapacityUnits"]) == (0, 0), (
        f"an on-demand table reports ZERO provisioned capacity rather than omitting the block; got "
        f"{od['ProvisionedThroughput']!r}"
    )


def _active(ddb, table: str) -> dict:
    """Poll to the one terminal state this check expects, then return the description."""
    deadline = time.monotonic() + 180.0
    last = None
    while time.monotonic() < deadline:
        last = ddb.describe_table(TableName=table)["Table"]
        if last["TableStatus"] == "ACTIVE":
            return last
        time.sleep(2)
    raise AssertionError(
        f"table {table!r} never reached ACTIVE within 180s; last status was "
        f"{last and last['TableStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
