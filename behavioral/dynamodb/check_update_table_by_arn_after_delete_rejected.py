"""update-table-by-arn-after-delete-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-by-arn-after-delete-rejected"
GROUP = "tables"
SERVICES = ["dynamodb"]


def _rejection(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {res!r}")


def _settled(ddb, name: str, protected: bool) -> dict:
    """Poll DescribeTable until the table is ACTIVE with the given deletion protection."""
    last = None
    for _ in range(25):
        last = ddb.describe_table(TableName=name)["Table"]
        if last["TableStatus"] == "ACTIVE" and last.get("DeletionProtectionEnabled") is protected:
            return last
        time.sleep(2)
    raise AssertionError(f"table never settled ACTIVE with protection={protected}: {last!r}")


def _unprotect_and_drop(ddb, name: str) -> None:
    """Turn deletion protection off if the table still exists, delete it and wait until it is gone."""
    try:
        if ddb.describe_table(TableName=name)["Table"].get("DeletionProtectionEnabled"):
            ddb.update_table(TableName=name, DeletionProtectionEnabled=False)
            _settled(ddb, name, False)
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable addressed by the table ARN changes the live table, and once the table is deleted
    the same ARN, and the bare name, are refused as not found while the item reads fail alike.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbua-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _unprotect_and_drop(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"id": {"S": "row-1"}, "note": {"S": "kept"}})

    ddb.update_table(TableName=arn, DeletionProtectionEnabled=True)
    on = _settled(ddb, table, True)
    assert on["TableArn"] == arn, "the ARN-addressed update landed on a table with a different ARN"

    ddb.update_table(TableName=arn, DeletionProtectionEnabled=False)
    _settled(ddb, table, False)

    ddb.delete_table(TableName=arn)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    missing = ("ResourceNotFoundException", f"Requested resource not found: Table: {table} not found")
    by_arn = _rejection(lambda: ddb.update_table(TableName=arn, DeletionProtectionEnabled=True))
    assert by_arn == missing, f"UpdateTable by ARN on the deleted table gave {by_arn!r}, wanted {missing!r}"
    by_name = _rejection(lambda: ddb.update_table(TableName=table, DeletionProtectionEnabled=True))
    assert by_name == missing, f"UpdateTable by name on the deleted table gave {by_name!r}"
    read = _rejection(lambda: ddb.get_item(TableName=arn, Key={"id": {"S": "row-1"}}))
    assert read == ("ResourceNotFoundException", "Requested resource not found"), (
        f"GetItem by ARN on the deleted table gave {read!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
