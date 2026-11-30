"""ddb-ltr-deleted-table-reports-deleting-then-leaves-the-inventory."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-deleted-table-reports-deleting-then-leaves-the-inventory"
GROUP = "table-inventory-status"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTable answers DELETING; the table then leaves ListTables and DescribeTable.

    A sibling table stays ACTIVE, so deleting by prefix or wiping the region fails. The transient
    listing of a DELETING table is not asserted, since observing it is timing-dependent.
    """
    ddb = ctx.client("dynamodb")
    tok = ctx.unique_name("sim2real-ddb-ltr-del-")
    doomed, keep = f"{tok}-doomed", f"{tok}-keep"
    _create(ctx, ddb, doomed)
    _create(ctx, ddb, keep)
    _active(ddb, doomed)
    _active(ddb, keep)

    resp = ddb.delete_table(TableName=doomed)["TableDescription"]
    assert (resp["TableName"], resp["TableStatus"]) == (doomed, "DELETING"), (
        f"DeleteTable answered {resp.get('TableName')!r} / {resp.get('TableStatus')!r}, expected {doomed!r} / 'DELETING'"
    )
    ddb.get_waiter("table_not_exists").wait(TableName=doomed, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    code, msg = _error(lambda: ddb.describe_table(TableName=doomed))
    assert code == "ResourceNotFoundException", f"DescribeTable on the deleted table raised {code!r}"
    expected = f"Requested resource not found: Table: {doomed} not found"
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"
    listed = _poll(lambda: [n for n in _list_all(ddb, ExclusiveStartTableName=tok) if n.startswith(tok)],
                   lambda ns: doomed not in ns, timeout_s=120.0,
                   description=f"{doomed} leaves ListTables")
    assert listed == [keep], f"after the delete ListTables shows {listed!r}, expected only [{keep!r}]"
    status = ddb.describe_table(TableName=keep)["Table"]["TableStatus"]
    assert status == "ACTIVE", f"the sibling {keep!r} is {status!r} after its neighbour was deleted"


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
    """The error (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _list_all(ddb, **kw) -> list[str]:
    """Every table name in the client's region, following LastEvaluatedTableName."""
    names: list[str] = []
    while True:
        page = ddb.list_tables(**kw)
        names.extend(page.get("TableNames") or [])
        if not page.get("LastEvaluatedTableName"):
            return names
        kw["ExclusiveStartTableName"] = page["LastEvaluatedTableName"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
