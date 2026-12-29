"""describe-table-after-create-table-converges-to-the-created-table."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-table-after-create-table-converges-to-the-created-table"
GROUP = "tables"
SERVICES = ["dynamodb"]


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


def _not_found(name: str) -> tuple:
    return ("ResourceNotFoundException", f"Requested resource not found: Table: {name} not found")


def _describe(ddb, name: str):
    """The Table description, or the (code, message) DescribeTable refused with."""
    try:
        return ddb.describe_table(TableName=name)["Table"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Right after CreateTable, DescribeTable may answer only the exact table-not-found refusal until it
    shows the table CreateTable described (same TableId, TableArn and keys), which reaches ACTIVE.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeTable.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-desc-")
    never = ctx.unique_name("sim2real-never-")

    absent = _describe(ddb, never)
    assert absent == _not_found(never), f"DescribeTable of a never-created table answered {absent!r}"

    keys = [{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}]
    created = ddb.create_table(
        TableName=name,
        KeySchema=keys,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))

    # CreateTable starts the transition, so its own status may be either value of the model enum.
    assert created["TableStatus"] in ("CREATING", "ACTIVE"), f"CreateTable status {created['TableStatus']!r}"
    assert created["TableName"] == name, f"CreateTable described {created['TableName']!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(name)}",
        created["TableArn"],
    ), f"CreateTable TableArn {created['TableArn']!r}"
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        created["TableId"]), f"CreateTable TableId {created['TableId']!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(5.0, min(240.0, left - 90)))
    while True:
        seen = _describe(ddb, name)
        if isinstance(seen, dict) and seen.get("TableStatus") == "ACTIVE":
            break
        if isinstance(seen, tuple):
            # Metadata of a new table is read eventually consistently; only not-found may show.
            assert seen == _not_found(name), f"DescribeTable of the new table answered {seen!r}"
        else:
            assert seen.get("TableStatus") == "CREATING", f"new table read as {seen.get('TableStatus')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} did not reach ACTIVE; last read {seen!r}")
        time.sleep(1)

    assert seen["TableId"] == created["TableId"], (
        f"DescribeTable shows TableId {seen['TableId']!r}, CreateTable returned {created['TableId']!r}")
    assert seen["TableArn"] == created["TableArn"], f"DescribeTable TableArn {seen['TableArn']!r}"
    assert seen["KeySchema"] == keys, f"DescribeTable KeySchema {seen['KeySchema']!r}, expected {keys!r}"
    assert seen["CreationDateTime"] == created["CreationDateTime"], (
        f"CreationDateTime moved from {created['CreationDateTime']!r} to {seen['CreationDateTime']!r}")
    assert seen["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", seen.get("BillingModeSummary")

    # The listing is read eventually too: poll until the new table is named.
    while True:
        listed = []
        for page in ddb.get_paginator("list_tables").paginate(ExclusiveStartTableName=name[:-1]):
            listed.extend(page["TableNames"])
            if any(t > name for t in page["TableNames"]):
                break
        if name in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTables after ACTIVE never held {name!r}; it read {listed[:5]!r}")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
