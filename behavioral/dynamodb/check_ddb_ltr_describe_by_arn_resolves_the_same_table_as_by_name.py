"""ddb-ltr-describe-by-arn-resolves-the-same-table-as-by-name."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-describe-by-arn-resolves-the-same-table-as-by-name"
GROUP = "table-inventory-reference-identity"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTable by ARN tracks the table's current state, not a snapshot pinned to that ARN.

    An inventory built from ARNs reads through them long after minting; it must see what
    UpdateTable changed later, not the billing mode and capacity the table had when first seen.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-ltr-arn-")
    _create(ctx, ddb, name, provisioned=True)
    before = _active(ddb, name)
    arn = before["TableArn"]
    assert before["ProvisionedThroughput"]["ReadCapacityUnits"] == 5, (
        f"setup: expected the table minted PROVISIONED at 5 RCU, got {before['ProvisionedThroughput']!r}"
    )

    ddb.update_table(TableName=name, BillingMode="PAY_PER_REQUEST")
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    by_name = ddb.describe_table(TableName=name)["Table"]
    by_arn = ddb.describe_table(TableName=arn)["Table"]

    fields = ("TableName", "TableArn", "TableId", "TableStatus", "KeySchema", "ProvisionedThroughput",
              "CreationDateTime", "BillingModeSummary")
    diff = {f: (by_name.get(f), by_arn.get(f)) for f in fields if by_name.get(f) != by_arn.get(f)}
    assert diff == {}, f"describe by ARN disagrees with describe by name after the billing-mode switch on {diff!r}"

    summary = by_arn.get("BillingModeSummary") or {}
    assert summary.get("BillingMode") == "PAY_PER_REQUEST", (
        f"describing by the pre-switch ARN must still report the POST-switch billing mode, got {summary!r}"
    )
    pt = by_arn.get("ProvisionedThroughput") or {}
    assert (pt.get("ReadCapacityUnits"), pt.get("WriteCapacityUnits")) == (0, 0), (
        f"describing by the pre-switch ARN must still report the POST-switch zeroed capacity, got {pt!r}"
    )


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, *, provisioned: bool = False) -> dict:
    """Create a one-key table and register its delete straight after; returns the create response."""
    kw = dict(TableName=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **_KEY)
    if provisioned:
        kw.update(BillingMode="PROVISIONED",
                  ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5})
    else:
        kw["BillingMode"] = "PAY_PER_REQUEST"
    resp = ddb.create_table(**kw)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: a CREATING table refuses DeleteTable, so wait for it to settle first (bounded)."""
    from botocore.exceptions import ClientError

    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "DELETING":
            return
        if status != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
