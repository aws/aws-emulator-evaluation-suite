"""create-table-gsi-read-capacity-zero-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-gsi-read-capacity-zero-rejected"
GROUP = "create-table-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _drop_table(ddb, name):
    """Delete ``name`` and wait until DescribeTable no longer finds it; any other error raises."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _table_spec(name, index_rcu):
    """A provisioned 2/2 table whose one GSI asks for ``index_rcu`` reads and 1 write."""
    return {
        "TableName": name,
        "AttributeDefinitions": [
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "warehouse", "AttributeType": "S"},
        ],
        "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
        "BillingMode": "PROVISIONED",
        "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 2},
        "GlobalSecondaryIndexes": [
            {
                "IndexName": "by-warehouse",
                "KeySchema": [{"AttributeName": "warehouse", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
                "ProvisionedThroughput": {
                    "ReadCapacityUnits": index_rcu,
                    "WriteCapacityUnits": 1,
                },
            }
        ],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GSI provisioned with 1 read unit is created, while the same table with 0 GSI read units
    is refused naming only that member, and no table of that name comes to exist.
    """
    ddb = ctx.client("dynamodb")
    accepted = ctx.unique_name("sim2real-gsircu-ok-")
    refused = ctx.unique_name("sim2real-gsircu-no-")

    ddb.create_table(**_table_spec(accepted, 1))
    ctx.on_cleanup(lambda n=accepted: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(
        TableName=accepted, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    # The index reaches ACTIVE with the table; poll until it does.
    deadline, pause = time.monotonic() + 300, 1.0
    while True:
        table = ddb.describe_table(TableName=accepted)["Table"]
        indexes = table.get("GlobalSecondaryIndexes") or []
        if indexes and indexes[0]["IndexStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"index never became ACTIVE: {indexes!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert [i["IndexName"] for i in indexes] == ["by-warehouse"], (
        f"accepted table lists indexes {[i['IndexName'] for i in indexes]!r}"
    )
    throughput = indexes[0]["ProvisionedThroughput"]
    assert (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"]) == (1, 1), (
        f"index throughput is {throughput!r}, expected 1 read and 1 write unit"
    )

    # A target that wrongly accepts the create must not leak the table.
    ctx.on_cleanup(lambda n=refused: _drop_table(ddb, n))
    # The SDK would stop 0 before sending it; the refusal graded here is the service's.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    got = _refusal(lambda: raw.create_table(**_table_spec(refused, 0)))
    want = (
        "ValidationException",
        "1 validation error detected: Value '0' at "
        "'globalSecondaryIndexes.1.member.provisionedThroughput.readCapacityUnits' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    )
    assert got == want, f"0 GSI read units: expected {want!r}, got {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=refused))
    gone = ("ResourceNotFoundException", f"Requested resource not found: Table: {refused} not found")
    assert absent == gone, f"after the refused create DescribeTable answered {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
