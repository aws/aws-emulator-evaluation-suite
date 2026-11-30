"""ddb-ltr-enabled-region-sweep-finds-tables-only-where-created."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-enabled-region-sweep-finds-tables-only-where-created"
GROUP = "table-inventory-region-sweep"
SERVICES = ["dynamodb", "ec2"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListTables sweep over EC2's enabled regions finds each table only where it was created.

    Two tables in the primary region, one in another; every other region lists none, so a merged
    cross-region table list over-counts the swept total.
    """
    primary, secondary = ctx.region, _other_region(ctx)
    tok = ctx.unique_name("sim2real-ddb-ltr-sweep-")
    plan = {primary: [f"{tok}-p1", f"{tok}-p2"], secondary: [f"{tok}-s1"]}
    for region, names in plan.items():
        ddb = ctx.client("dynamodb", region=region)
        for n in names:
            _create(ctx, ddb, n)
    for region, names in plan.items():
        for n in names:
            _active(ctx.client("dynamodb", region=region), n)

    regions = sorted(r["RegionName"] for r in ctx.client("ec2").describe_regions()["Regions"])
    assert primary in regions and secondary in regions, (
        f"DescribeRegions returned {regions!r}, which omits {primary!r} or {secondary!r}"
    )
    found = {}
    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        found[region] = sorted(n for n in _list_all(ddb, ExclusiveStartTableName=tok) if n.startswith(tok))

    assert found[primary] == plan[primary], f"{primary} lists {found[primary]!r}, expected {plan[primary]!r}"
    assert found[secondary] == plan[secondary], (
        f"{secondary} lists {found[secondary]!r}, expected {plan[secondary]!r}"
    )
    stray = {r: ns for r, ns in found.items() if ns and r not in plan}
    assert stray == {}, f"tables appear in regions they were never created in: {stray!r}"
    total = sum(len(ns) for ns in found.values())
    assert total == 3, f"the swept total is {total!r} across {len(regions)} regions, expected 3"


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, *, provisioned: bool = False) -> dict:
    """Create a one-key table and register its delete straight after; returns the create response."""
    kw = dict(TableName=name, **_KEY)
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


def _list_all(ddb, **kw) -> list[str]:
    """Every table name in the client's region, following LastEvaluatedTableName."""
    names: list[str] = []
    while True:
        page = ddb.list_tables(**kw)
        names.extend(page.get("TableNames") or [])
        if not page.get("LastEvaluatedTableName"):
            return names
        kw["ExclusiveStartTableName"] = page["LastEvaluatedTableName"]


def _other_region(ctx) -> str:
    """The scenario's second region: us-east-1, unless the check already runs there."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
