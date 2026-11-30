"""vvd-duplicate-table-name-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-duplicate-table-name-rejected"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A duplicate CreateTable against a still-CREATING table is refused with a distinct
    "still in use: Table is being created" message, not the "already exists" one an ACTIVE
    duplicate gets, and the in-flight original settles with its own schema untouched."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-dup-")
    ctx.on_cleanup(lambda: _drop(ddb, name))
    created = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST")["TableDescription"]
    assert created["TableStatus"] == "CREATING", (
        f"the table is already {created['TableStatus']!r} right after CreateTable returned; "
        "the race this check targets needs it still in flight"
    )

    code, message = _error(lambda: ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}]))
    assert code == "ResourceInUseException", f"a duplicate CreateTable against a CREATING table raised {code!r}"
    expected = f"Attempt to change a resource which is still in use: Table is being created: {name}"
    assert message == expected, f"expected the message {expected!r}, got {message!r}"

    settled = _active(ddb, name)
    keys = [(k["AttributeName"], k["KeyType"]) for k in settled["KeySchema"]]
    assert keys == [("PK", "HASH"), ("SK", "RANGE")], f"the refused duplicate changed the keys to {keys!r}"
    assert settled["TableId"] == created["TableId"], (
        f"the table id moved from {created['TableId']!r} to {settled['TableId']!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. A call that SUCCEEDS is the strongest finding a
    negative can make, so it raises rather than returning a sentinel that reads like a mismatch."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


def _drop(ddb, name: str) -> None:
    """Delete the table, waiting out CREATING first; any other failure raises so a leak is visible."""
    _active(ddb, name)
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
