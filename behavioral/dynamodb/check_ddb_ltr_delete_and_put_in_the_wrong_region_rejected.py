"""ddb-ltr-delete-and-put-in-the-wrong-region-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-delete-and-put-in-the-wrong-region-rejected"
GROUP = "table-inventory-negative"
SERVICES = ["dynamodb"]

_KEY = {"id": {"S": "probe"}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteTable and PutItem by name in a region without the table are ResourceNotFoundException and leave the table intact.

    A delete or write sent to the wrong regional endpoint must never reach the same-named table
    elsewhere; the identical delete sent to the table's own region then removes it.
    """
    other = _other_region(ctx)
    here = ctx.client("dynamodb")
    there = ctx.client("dynamodb", region=other)
    name = ctx.unique_name("sim2real-ddb-ltr-wrdel-")
    _create(ctx, there, name)
    _active(there, name)
    stored = {**_KEY, "home": {"S": other}}
    there.put_item(TableName=name, Item=stored)

    got = _error(lambda: here.delete_table(TableName=name))
    want = ("ResourceNotFoundException", f"Requested resource not found: Table: {name} not found")
    assert got == want, f"DeleteTable({name!r}) in {ctx.region} answered {got!r}, expected {want!r}"
    got = _error(lambda: here.put_item(TableName=name, Item={**_KEY, "home": {"S": ctx.region}}))
    want = ("ResourceNotFoundException", "Requested resource not found")
    assert got == want, f"PutItem into {name!r} in {ctx.region} answered {got!r}, expected {want!r}"

    status = there.describe_table(TableName=name)["Table"]["TableStatus"]
    assert status == "ACTIVE", f"after the refused delete the {other} table is {status!r}, expected ACTIVE"
    item = there.get_item(TableName=name, Key=_KEY, ConsistentRead=True).get("Item")
    assert item == stored, f"the {other} item is {item!r} after the refused put, expected {stored!r}"

    gone = there.delete_table(TableName=name)["TableDescription"]["TableName"]
    assert gone == name, f"DeleteTable in {other} described {gone!r}, expected {name!r}"
    there.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    got = _error(lambda: there.describe_table(TableName=name))
    want = ("ResourceNotFoundException", f"Requested resource not found: Table: {name} not found")
    assert got == want, f"DescribeTable after the delete in {other} answered {got!r}, expected {want!r}"


_SCHEMA = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
           "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str) -> None:
    """Create a tagged one-key on-demand table and register its delete straight after."""
    ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                     Tags=[{"Key": "sim2real", "Value": CHECK}], **_SCHEMA)
    ctx.on_cleanup(lambda: _drop(ddb, name))


def _drop(ddb, name: str) -> None:
    """Teardown that raises on failure; a table already gone is done."""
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


def _error(fn) -> tuple:
    """The (code, message) fn() raises; an AssertionError when it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _other_region(ctx) -> str:
    """A second region distinct from the check's own."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
