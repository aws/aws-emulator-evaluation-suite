"""delete-item-missing-the-sort-key-rejected-and-item-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-missing-the-sort-key-rejected-and-item-kept"
GROUP = "primary-key-addressing"
SERVICES = ["dynamodb"]


def _rejection(fn) -> tuple[str, str]:
    """Code and message ``fn`` is rejected with; raises if ``fn`` succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e["Message"]
    raise AssertionError(f"expected a rejection, the call succeeded with {resp!r}")


def _teardown_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until it no longer exists."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _active(ddb, name: str, budget_s: float = 240.0) -> None:
    """Wait for ``name`` to report ACTIVE, tolerating a not-yet-visible table."""
    end = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if last == "ACTIVE":
            return
        if time.monotonic() > end:
            raise AssertionError(f"table still {last!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteItem on a composite-key table needs both key attributes: without the sort key it
    is refused and the item survives; with the full key the item is removed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-delkey-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "device", "AttributeType": "S"},
            {"AttributeName": "reading_at", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "device", "KeyType": "HASH"},
            {"AttributeName": "reading_at", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _teardown_table(ddb, name))
    _active(ddb, table)

    item = {"device": {"S": "therm-9"}, "reading_at": {"S": "t0815"}, "celsius": {"N": "21.5"}}
    ddb.put_item(TableName=table, Item=item)
    key = {"device": {"S": "therm-9"}, "reading_at": {"S": "t0815"}}
    present = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert present == item, f"the stored item read back as {present!r}"

    got = _rejection(lambda: ddb.delete_item(
        TableName=table, Key={"device": {"S": "therm-9"}}, ReturnValues="ALL_OLD"))
    assert got == ("ValidationException", "The provided key element does not match the schema"), (
        f"DeleteItem without the sort key returned {got!r}"
    )

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == item, f"after the refused delete the item read back as {kept!r}"

    old = ddb.delete_item(TableName=table, Key=key, ReturnValues="ALL_OLD").get("Attributes")
    assert old == item, f"the full-key DeleteItem returned old attributes {old!r}"

    gone = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in gone, f"the deleted item is still readable: {gone.get('Item')!r}"
    repeat = ddb.delete_item(TableName=table, Key=key, ReturnValues="ALL_OLD")
    assert "Attributes" not in repeat, (
        f"a second delete of the removed key returned old attributes {repeat.get('Attributes')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
