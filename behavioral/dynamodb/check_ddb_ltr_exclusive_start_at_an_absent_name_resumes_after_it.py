"""ddb-ltr-exclusive-start-at-an-absent-name-resumes-after-it."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-exclusive-start-at-an-absent-name-resumes-after-it"
GROUP = "table-inventory-pagination"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExclusiveStartTableName is a name-order cursor: an absent name resumes strictly after it.

    A cursor `<tok>-a0` that names no table resumes at `<tok>-b`; an existing name is excluded.
    """
    ddb = ctx.client("dynamodb")
    tok = ctx.unique_name("sim2real-ddb-ltr-cur-")
    a, b = f"{tok}-a", f"{tok}-b"
    _create(ctx, ddb, a)
    _create(ctx, ddb, b)
    _active(ddb, a)
    _active(ddb, b)

    absent = [n for n in ddb.list_tables(ExclusiveStartTableName=f"{tok}-a0")["TableNames"]
              if n.startswith(tok)]
    assert absent == [b], f"resuming after the absent name {tok}-a0 returned {absent!r}, expected [{b!r}]"

    exact = [n for n in ddb.list_tables(ExclusiveStartTableName=a)["TableNames"] if n.startswith(tok)]
    assert exact == [b], f"resuming after the existing name {a!r} returned {exact!r}, expected [{b!r}]"

    before = [n for n in ddb.list_tables(ExclusiveStartTableName=tok)["TableNames"] if n.startswith(tok)]
    assert before == [a, b], f"resuming after the bare prefix {tok!r} returned {before!r}, expected [{a!r}, {b!r}]"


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
