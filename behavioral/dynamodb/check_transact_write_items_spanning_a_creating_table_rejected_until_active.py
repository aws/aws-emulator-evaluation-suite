"""transact-write-items-spanning-a-creating-table-rejected-until-active."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-spanning-a-creating-table-rejected-until-active"
GROUP = "transactions"
SERVICES = ["dynamodb"]

NOT_READY = ("ResourceNotFoundException", "Requested resource not found")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _new_table(ddb, name: str) -> dict:
    return ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the transaction to be refused, but it succeeded: {result!r}")


def _await_writable(ddb, table: str, ctx) -> None:
    """Poll until a put on the ACTIVE table is served; a new table can refuse writes briefly."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    probe = {"pk": {"S": "writable-probe"}}
    while True:
        try:
            ddb.put_item(TableName=table, Item=probe)
            ddb.delete_item(TableName=table, Key=probe)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table} stayed unwritable after it reported ACTIVE")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A TransactWriteItems naming a table CreateTable still reports CREATING is refused with
    ResourceNotFoundException and writes nothing, not even its put to an ACTIVE table; once the
    new table is ACTIVE the identical transaction commits both items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    ready = ctx.unique_name("sim2real-txready-")
    _new_table(ddb, ready)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, ready), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=ready, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    _await_writable(ddb, ready, ctx)

    fresh = ctx.unique_name("sim2real-txfresh-")
    ready_item = {"pk": {"S": "in-ready-table"}, "v": {"S": "one"}}
    fresh_item = {"pk": {"S": "in-fresh-table"}, "v": {"S": "two"}}
    items = [
        {"Put": {"TableName": ready, "Item": ready_item}},
        {"Put": {"TableName": fresh, "Item": fresh_item}},
    ]

    created = _new_table(ddb, fresh)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, fresh), "ResourceNotFoundException"))
    status = created["TableDescription"]["TableStatus"]
    assert status == "CREATING", f"CreateTable answered status {status!r}, expected 'CREATING'"

    got = _refusal(lambda: ddb.transact_write_items(TransactItems=items))
    assert got == NOT_READY, (
        f"a transaction naming a CREATING table answered {got!r}, expected {NOT_READY!r}")

    seen = ddb.get_item(TableName=ready, Key={"pk": ready_item["pk"]}, ConsistentRead=True)
    assert "Item" not in seen, (
        f"the refused transaction still wrote to the ACTIVE table: {seen['Item']!r}")

    ddb.get_waiter("table_exists").wait(TableName=fresh, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    _await_writable(ddb, fresh, ctx)
    early = ddb.get_item(TableName=fresh, Key={"pk": fresh_item["pk"]}, ConsistentRead=True)
    assert "Item" not in early, (
        f"the refused transaction still wrote to the new table: {early['Item']!r}")
    ddb.transact_write_items(TransactItems=items)
    stored_ready = ddb.get_item(TableName=ready, Key={"pk": ready_item["pk"]},
                                ConsistentRead=True).get("Item")
    stored_fresh = ddb.get_item(TableName=fresh, Key={"pk": fresh_item["pk"]},
                                ConsistentRead=True).get("Item")
    assert stored_ready == ready_item, f"the committed transaction stored {stored_ready!r} in the ready table"
    assert stored_fresh == fresh_item, f"the committed transaction stored {stored_fresh!r} in the new table"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
