"""ddb-ltr-provisioned-table-omits-billing-summary-and-round-trips-capacity."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-provisioned-table-omits-billing-summary-and-round-trips-capacity"
GROUP = "table-inventory-representation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PROVISIONED table describes its declared 5/5 capacity, mirrors it as WarmThroughput, omits
    BillingModeSummary (it appears only once a table has been on-demand) and unrequested blocks.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-ltr-prov-")
    _create(ctx, ddb, name, provisioned=True)
    t = _active(ddb, name)

    assert t["TableStatus"] == "ACTIVE", f"table status is {t['TableStatus']!r}, expected 'ACTIVE'"
    assert t["KeySchema"] == _KEY["KeySchema"], f"key schema round-tripped as {t['KeySchema']!r}"
    assert t["AttributeDefinitions"] == _KEY["AttributeDefinitions"], (
        f"attribute definitions round-tripped as {t['AttributeDefinitions']!r}"
    )
    pt = t["ProvisionedThroughput"]
    got = (pt.get("ReadCapacityUnits"), pt.get("WriteCapacityUnits"), pt.get("NumberOfDecreasesToday"))
    assert got == (5, 5, 0), f"ProvisionedThroughput is {pt!r}, expected 5 read / 5 write / 0 decreases"
    assert "BillingModeSummary" not in t, (
        f"a PROVISIONED table must omit BillingModeSummary, got {t.get('BillingModeSummary')!r}"
    )
    wt = t.get("WarmThroughput") or {}
    assert (wt.get("ReadUnitsPerSecond"), wt.get("WriteUnitsPerSecond")) == (5, 5), (
        f"WarmThroughput is {wt!r}, expected it to mirror the 5/5 provisioned capacity"
    )
    assert t.get("DeletionProtectionEnabled") is False, (
        f"DeletionProtectionEnabled is {t.get('DeletionProtectionEnabled')!r}, expected the default False"
    )
    unrequested = sorted(k for k in ("StreamSpecification", "GlobalSecondaryIndexes",
                                      "LocalSecondaryIndexes", "SSEDescription", "Replicas")
                         if k in t)
    assert unrequested == [], f"describe carries blocks that were never requested: {unrequested!r}"
    assert (t["ItemCount"], t["TableSizeBytes"]) == (0, 0), (
        f"an empty table reports ItemCount={t['ItemCount']!r} TableSizeBytes={t['TableSizeBytes']!r}"
    )
    assert t["TableArn"].split(":")[3] == ctx.region and t["TableArn"].endswith(f":table/{name}"), (
        f"TableArn {t['TableArn']!r} does not name region {ctx.region!r} and table {name!r}"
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
    """A CREATING table refuses DeleteTable, so wait (bounded) for it to settle first."""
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
