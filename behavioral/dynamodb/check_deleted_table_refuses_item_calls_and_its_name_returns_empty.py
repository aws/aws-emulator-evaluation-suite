"""deleted-table-refuses-item-calls-and-its-name-returns-empty."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-table-refuses-item-calls-and-its-name-returns-empty'
GROUP = 'table-lifecycle'
SERVICES = ['dynamodb']

_GONE_BUDGET_S = 240


def _drop(ddb, name: str) -> None:
    """Delete the table once it can be deleted; an absent table is already gone."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "CREATING":
            ddb.get_waiter("table_exists").wait(
                TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
            )
        if status != "DELETING":
            ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {str(answer)[:400]!r}")


def _create(ddb, name: str) -> dict:
    return ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]


def _wait_gone(ddb, name: str, ctx) -> None:
    """Poll DescribeTable until the table is not found, within what the check has left."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_GONE_BUDGET_S, left - 60 if left else _GONE_BUDGET_S)
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted table still describes as {status!r}")
        time.sleep(2)


def _served_read(ddb, name: str, key: dict) -> dict:
    """GetItem on a table just made ACTIVE, polled while its name still answers not found."""
    deadline = time.monotonic() + 120
    while True:
        try:
            return ddb.get_item(TableName=name, Key=key, ConsistentRead=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the re-created ACTIVE table still refused GetItem") from exc
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Once DeleteTable completes, item reads and writes on the name are refused as not found, and
    a table created again under that name starts empty: no item outlives the deleted table."""
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbgone-")
    key = {"id": {"S": "survivor"}}

    first = _create(ddb, table)
    ctx.on_cleanup(lambda: _drop(ddb, table))
    assert first["TableStatus"] in ("CREATING", "ACTIVE"), (
        f"CreateTable answered status {first['TableStatus']!r}"
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    ddb.put_item(TableName=table, Item={**key, "note": {"S": "written before delete"}})
    before = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert before.get("Item", {}).get("note") == {"S": "written before delete"}, (
        f"the control read before delete returned {before.get('Item')!r}"
    )

    deleted = ddb.delete_table(TableName=table)["TableDescription"]
    assert deleted["TableStatus"] in ("ACTIVE", "DELETING"), (
        f"DeleteTable answered status {deleted['TableStatus']!r}"
    )
    _wait_gone(ddb, table, ctx)

    missing = ("ResourceNotFoundException", "Requested resource not found")
    got = _refused(lambda: ddb.get_item(TableName=table, Key=key, ConsistentRead=True))
    assert got == missing, f"GetItem on the deleted table gave {got!r}"
    got = _refused(lambda: ddb.put_item(TableName=table, Item={**key, "note": {"S": "late"}}))
    assert got == missing, f"PutItem on the deleted table gave {got!r}"
    code, message = _refused(lambda: ddb.delete_table(TableName=table))
    assert code == "ResourceNotFoundException", (
        f"a second DeleteTable on the deleted table gave code {code!r}"
    )
    assert message.startswith("Requested resource not found") and table in message, (
        f"a second DeleteTable answered {message!r}, expected a not-found message naming the table"
    )

    _create(ddb, table)
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    # The re-created name may take a moment to route item calls to the new table.
    again = _served_read(ddb, table, key)
    assert "Item" not in again, f"the re-created table holds the old item {again.get('Item')!r}"
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 0, f"the re-created table scans {count} items, expected none"
    ddb.put_item(TableName=table, Item={**key, "note": {"S": "written after re-create"}})
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert after.get("Item", {}).get("note") == {"S": "written after re-create"}, (
        f"the re-created table read back {after.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
