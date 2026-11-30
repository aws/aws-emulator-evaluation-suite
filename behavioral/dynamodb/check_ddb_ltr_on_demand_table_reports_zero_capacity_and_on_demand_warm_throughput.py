"""ddb-ltr-on-demand-table-reports-zero-capacity-and-on-demand-warm-throughput."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-on-demand-table-reports-zero-capacity-and-on-demand-warm-throughput"
GROUP = "table-inventory-representation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PAY_PER_REQUEST table reports a billing summary switched at creation time, zero-unit
    ProvisionedThroughput, the on-demand warm-throughput baseline (12000/4000), and no
    OnDemandThroughput.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-ltr-od-")
    _create(ctx, ddb, name)
    t = _active(ddb, name)

    summary = t.get("BillingModeSummary") or {}
    assert summary.get("BillingMode") == "PAY_PER_REQUEST", (
        f"BillingModeSummary is {summary!r}, expected BillingMode PAY_PER_REQUEST"
    )
    assert summary.get("LastUpdateToPayPerRequestDateTime") == t["CreationDateTime"], (
        f"a table created on-demand switched at {summary.get('LastUpdateToPayPerRequestDateTime')!r}, "
        f"expected its creation time {t['CreationDateTime']!r}"
    )
    pt = t.get("ProvisionedThroughput")
    assert pt is not None, "an on-demand table must still carry ProvisionedThroughput (with zero units)"
    got = (pt.get("ReadCapacityUnits"), pt.get("WriteCapacityUnits"), pt.get("NumberOfDecreasesToday"))
    assert got == (0, 0, 0), f"ProvisionedThroughput is {pt!r}, expected 0 read / 0 write / 0 decreases"
    wt = t.get("WarmThroughput") or {}
    assert (wt.get("ReadUnitsPerSecond"), wt.get("WriteUnitsPerSecond")) == (12000, 4000), (
        f"WarmThroughput is {wt!r}, expected the on-demand baseline 12000 reads / 4000 writes"
    )
    assert "OnDemandThroughput" not in t, (
        f"no maximum was requested, yet describe reports OnDemandThroughput {t.get('OnDemandThroughput')!r}"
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
