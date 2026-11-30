"""ddb-ltr-list-tables-limit-over-100-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-list-tables-limit-over-100-rejected"
GROUP = "table-inventory-negative"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTables with Limit=101 is refused with ValidationException and its exact message;
    Limit=100 is accepted and lists the probe table.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-ltr-lim-")
    _create(ctx, ddb, name)
    _active(ddb, name)

    code, message = _error(lambda: ddb.list_tables(Limit=101))
    assert code == "ValidationException", f"ListTables(Limit=101) raised {code!r}, expected ValidationException"
    expected_message = (
        "1 validation error detected: Value '101' at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 100"
    )
    assert message == expected_message, f"ListTables(Limit=101) message was {message!r}, expected {expected_message!r}"

    page = ddb.list_tables(Limit=100, ExclusiveStartTableName=name[:-1])
    names = page.get("TableNames") or []
    assert len(names) <= 100, f"Limit=100 returned {len(names)} names"
    assert name in names, f"ListTables(Limit=100) starting just before {name!r} returned {names[:5]!r}"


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
