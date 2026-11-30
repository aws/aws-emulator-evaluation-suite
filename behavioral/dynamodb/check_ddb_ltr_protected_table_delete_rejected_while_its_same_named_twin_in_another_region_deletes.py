"""ddb-ltr-protected-table-delete-rejected-while-its-same-named-twin-in-another-region-deletes."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-protected-table-delete-rejected-while-its-same-named-twin-in-another-region-deletes"
GROUP = "table-inventory-region-scope"
SERVICES = ["dynamodb"]

_PROTECTED = ("Resource cannot be deleted as it is currently protected against deletion. "
              "Disable deletion protection first.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deletion protection set on one region's table refuses its DeleteTable while the same-named table in another region deletes, and clearing the flag lets the protected one go.

    Table settings belong to the regional table, not to the name, so a guard in one region neither leaks to nor is lost through the other.
    """
    regions = (ctx.region, _other_region(ctx))
    first, second = regions
    here = ctx.client("dynamodb", region=first)
    there = ctx.client("dynamodb", region=second)
    clients = {first: here, second: there}
    name = ctx.unique_name("sim2real-ddb-ltr-guard-")
    for r in regions:
        _create(ctx, clients[r], name)
    for r in regions:
        _active(clients[r], name)

    here.update_table(TableName=name, DeletionProtectionEnabled=True)
    _poll(lambda: here.describe_table(TableName=name)["Table"],
          lambda t: t["DeletionProtectionEnabled"] is True,
          description=f"deletion protection on the {first} copy enabled")
    other = there.describe_table(TableName=name)["Table"]
    assert other["DeletionProtectionEnabled"] is False, (
        f"protecting the {first} copy changed the {second} copy to {other['DeletionProtectionEnabled']!r}"
    )

    got = _error(lambda: here.delete_table(TableName=name))
    assert got == ("ValidationException", _PROTECTED), (
        f"DeleteTable on the protected {first} copy answered {got!r}, expected "
        f"{('ValidationException', _PROTECTED)!r}"
    )

    there.delete_table(TableName=name)
    there.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    code = _error(lambda: there.describe_table(TableName=name))[0]
    assert code == "ResourceNotFoundException", f"the deleted {second} copy describes as {code!r}"
    kept = here.describe_table(TableName=name)["Table"]
    assert (kept["TableStatus"], kept["DeletionProtectionEnabled"]) == ("ACTIVE", True), (
        f"after the {second} delete the {first} copy is {kept['TableStatus']!r} with protection "
        f"{kept['DeletionProtectionEnabled']!r}, expected ACTIVE and protected"
    )

    here.update_table(TableName=name, DeletionProtectionEnabled=False)
    _poll(lambda: here.describe_table(TableName=name)["Table"],
          lambda t: t["DeletionProtectionEnabled"] is False,
          description=f"deletion protection on the {first} copy cleared")
    here.delete_table(TableName=name)
    here.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    code = _error(lambda: here.describe_table(TableName=name))[0]
    assert code == "ResourceNotFoundException", (
        f"after clearing protection the deleted {first} copy describes as {code!r}"
    )


def _other_region(ctx) -> str:
    """A second region distinct from the account's; which one does not matter, only that it differs."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, **extra) -> dict:
    """Create a tagged one-key on-demand table and register its delete straight after."""
    resp = ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                            Tags=[{"Key": "sim2real", "Value": CHECK}], **_KEY, **extra)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: wait for a settled table, clear deletion protection, delete; a missing table is done."""
    from botocore.exceptions import ClientError

    try:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "DELETING":
            return
        if table["TableStatus"] != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        if table.get("DeletionProtectionEnabled"):
            ddb.update_table(TableName=name, DeletionProtectionEnabled=False)
            _poll(lambda: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["DeletionProtectionEnabled"] is False,
                  description=f"deletion protection on {name} cleared")
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
