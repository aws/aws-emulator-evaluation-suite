"""update-table-gsi-update-index-name-over-255-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-gsi-update-index-name-over-255-characters-rejected"
GROUP = "secondary-indexes"
SERVICES = ["dynamodb"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop_table(ddb, name):
    """Delete ``name`` once it is ACTIVE and wait until DescribeTable no longer finds it."""
    try:
        _settled(ddb, name, lambda t: True)
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _settled(ddb, name, holds, budget_s=600):
    """Poll until the table and every index are ACTIVE and ``holds(table)``; return the table."""
    deadline = time.monotonic() + budget_s
    while True:
        t = ddb.describe_table(TableName=name)["Table"]
        statuses = [t["TableStatus"]] + [g["IndexStatus"] for g in t.get("GlobalSecondaryIndexes", [])]
        if all(s == "ACTIVE" for s in statuses) and holds(t):
            return t
        if time.monotonic() > deadline:
            raise AssertionError(f"table did not settle; statuses {statuses!r}")
        time.sleep(2)


def _gsi_capacity(table):
    (gsi,) = table["GlobalSecondaryIndexes"]
    tp = gsi["ProvisionedThroughput"]
    return gsi["IndexName"], tp["ReadCapacityUnits"], tp["WriteCapacityUnits"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a GSI Update whose IndexName is 256 characters, leaving the index's
    throughput unchanged, while the same Update naming the index's own 255-character name applies.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gsiname-")
    index = ("ix" + "q" * 253)[:255]
    assert len(index) == 255, f"index name length {len(index)}"

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        GlobalSecondaryIndexes=[{
            "IndexName": index,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    before = _settled(ddb, table, lambda t: True)
    assert _gsi_capacity(before) == (index, 1, 1), (
        f"the created index read back as {_gsi_capacity(before)!r}, expected its name with 1/1"
    )

    too_long = index + "q"
    raised = {"ReadCapacityUnits": 2, "WriteCapacityUnits": 2}
    got = _refusal(lambda: ddb.update_table(
        TableName=table,
        GlobalSecondaryIndexUpdates=[
            {"Update": {"IndexName": too_long, "ProvisionedThroughput": raised}}
        ],
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at "
        "'globalSecondaryIndexUpdates.1.member.update.indexName' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    )
    assert got == want, f"a 256-character IndexName gave {got!r}, expected {want!r}"

    unchanged = ddb.describe_table(TableName=table)["Table"]
    assert unchanged["TableStatus"] == "ACTIVE", (
        f"the refused update left the table {unchanged['TableStatus']!r}, expected 'ACTIVE'"
    )
    assert _gsi_capacity(unchanged) == (index, 1, 1), (
        f"after the refusal the index reads {_gsi_capacity(unchanged)!r}, expected 1/1"
    )

    ddb.update_table(
        TableName=table,
        GlobalSecondaryIndexUpdates=[
            {"Update": {"IndexName": index, "ProvisionedThroughput": raised}}
        ],
    )
    after = _settled(ddb, table, lambda t: _gsi_capacity(t)[1:] == (2, 2))
    assert _gsi_capacity(after) == (index, 2, 2), (
        f"the 255-character Update left the index at {_gsi_capacity(after)!r}, expected 2/2"
    )
    base = after["ProvisionedThroughput"]
    assert (base["ReadCapacityUnits"], base["WriteCapacityUnits"]) == (1, 1), (
        f"the index update changed the base table throughput to {base!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
