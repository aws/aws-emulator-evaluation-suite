"""ddb-ltr-duplicate-table-name-in-one-region-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-duplicate-table-name-in-one-region-rejected"
GROUP = "table-inventory-negative"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Table names are unique per account PER REGION: a same-region CreateTable reusing an ACTIVE
    name is refused with ResourceInUseException and changes nothing, while the identical request
    in another region is accepted and gets its own TableId.
    """
    here = ctx.client("dynamodb")
    there = ctx.client("dynamodb", region=_other_region(ctx))
    name = ctx.unique_name("sim2real-ddb-ltr-dup-")
    _create(ctx, here, name, provisioned=True)
    before = _active(here, name)

    got = _error(lambda: here.create_table(TableName=name, BillingMode="PAY_PER_REQUEST", **_KEY))
    assert got == ("ResourceInUseException", f"Table already exists: {name}"), (
        f"a second CreateTable for {name!r} in {ctx.region} raised {got!r}, expected "
        f"{('ResourceInUseException', f'Table already exists: {name}')!r}"
    )
    after = here.describe_table(TableName=name)["Table"]
    assert after["TableId"] == before["TableId"], (
        f"the refused create replaced the table: TableId {before['TableId']!r} -> {after['TableId']!r}"
    )
    assert "BillingModeSummary" not in after and after["ProvisionedThroughput"]["ReadCapacityUnits"] == 5, (
        f"the refused PAY_PER_REQUEST create changed billing: {after.get('BillingModeSummary')!r} / "
        f"{after['ProvisionedThroughput']!r}"
    )

    resp = _create(ctx, there, name)
    assert resp["TableDescription"]["TableName"] == name, f"the other-region create answered {resp['TableDescription']!r}"
    other = _active(there, name)
    assert other["TableId"] != before["TableId"], (
        f"the {_other_region(ctx)} table shares TableId {other['TableId']!r} with the {ctx.region} one"
    )


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, *, provisioned: bool = False) -> dict:
    """Create a tagged one-key table and register its delete straight after; returns the create response."""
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _other_region(ctx) -> str:
    """The scenario's second region: us-east-1, unless the account already runs there."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
