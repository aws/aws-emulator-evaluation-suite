"""ddb-wf-composite-key-table-round-trip."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-composite-key-table-round-trip"
GROUP = "representation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A composite-key on-demand table carrying a GSI on a third, index-only attribute
    round-trips its own key schema and attribute definitions, and the index's key schema,
    projection, status and ARN, through a later DescribeTable.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-cfg-")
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

    desc = ddb.describe_table(TableName=name)["Table"]

    assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"},
                                 {"AttributeName": "timestamp", "KeyType": "RANGE"}], (
        f"KeySchema came back as {desc['KeySchema']!r} -- HASH must precede RANGE and both "
        f"attribute names must survive"
    )
    attrs = {a["AttributeName"]: a["AttributeType"] for a in desc["AttributeDefinitions"]}
    assert attrs == {"id": "S", "timestamp": "S", "workflowId": "S"}, (
        f"AttributeDefinitions round-tripped as {attrs!r}; only the three KEY attributes are "
        f"declarable and their types must survive"
    )
    assert desc["TableStatus"] == "ACTIVE", (
        f"table reports status {desc['TableStatus']!r} after table_exists returned, expected ACTIVE"
    )
    assert desc["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
        f"BillingModeSummary is {desc.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
    )
    pt = desc["ProvisionedThroughput"]
    assert (pt["ReadCapacityUnits"], pt["WriteCapacityUnits"]) == (0, 0), (
        f"an on-demand table reported provisioned throughput {pt!r}; both capacity units must be 0"
    )
    assert desc["ItemCount"] == 0, (
        f"a table with no writes reports ItemCount {desc['ItemCount']!r}, expected 0"
    )
    assert desc["TableArn"].endswith(f":table/{name}"), (
        f"TableArn {desc['TableArn']!r} does not end in ':table/{name}'"
    )
    assert desc["TableName"] == name, (
        f"DescribeTable echoed TableName {desc['TableName']!r}, expected {name!r}"
    )

    gsis = {g["IndexName"]: g for g in (desc.get("GlobalSecondaryIndexes") or [])}
    assert set(gsis) == {"WorkflowIndex"}, (
        f"the table reports indexes {sorted(gsis)!r}, expected exactly ['WorkflowIndex']"
    )
    gsi = gsis["WorkflowIndex"]
    assert gsi["KeySchema"] == [{"AttributeName": "workflowId", "KeyType": "HASH"}], (
        f"WorkflowIndex came back with key schema {gsi['KeySchema']!r}, expected a lone HASH key "
        f"on workflowId -- an index declared with no RANGE key must not acquire one"
    )
    assert gsi["Projection"] == {"ProjectionType": "ALL"}, (
        f"WorkflowIndex reports projection {gsi['Projection']!r}, expected ProjectionType=ALL "
        f"with no NonKeyAttributes key"
    )
    assert gsi["IndexStatus"] == "ACTIVE", (
        f"WorkflowIndex reports {gsi['IndexStatus']!r} on a table that reached ACTIVE; an index "
        f"created WITH the table is active with it"
    )
    want_arn = desc["TableArn"] + "/index/WorkflowIndex"
    assert gsi["IndexArn"] == want_arn, (
        f"WorkflowIndex's ARN is {gsi['IndexArn']!r}, expected it derived from the table ARN as "
        f"{want_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
