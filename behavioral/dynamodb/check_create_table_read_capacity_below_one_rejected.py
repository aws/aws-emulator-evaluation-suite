"""create-table-read-capacity-below-one-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-read-capacity-below-one-rejected"
GROUP = "create-table"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; acceptance raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _await_active(ddb, table: str, budget_s: float = 240.0) -> dict:
    """DescribeTable's Table once its status is ACTIVE; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {desc['TableStatus']!r} for {budget_s}s")
        time.sleep(3)


def _drop(ddb, table: str) -> None:
    """Delete ``table`` once it can be deleted and wait until DynamoDB reports it gone."""
    try:
        _await_active(ddb, table)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A provisioned CreateTable with ReadCapacityUnits 0 is refused and creates nothing, while
    ReadCapacityUnits 1, the floor, is accepted, read back as 1 and serves a strong read.
    """
    ddb = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-rcufloor-")

    def create(read_units: int):
        return ddb.create_table(
            TableName=table,
            AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
            BillingMode="PROVISIONED",
            ProvisionedThroughput={"ReadCapacityUnits": read_units, "WriteCapacityUnits": 1},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    got = _refusal(lambda: create(0))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'provisionedThroughput.readCapacityUnits' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    ), f"ReadCapacityUnits 0 was answered with {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=table))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {table} not found",
    ), f"after the refused create, DescribeTable answered {absent!r}"

    create(1)
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    desc = _await_active(ddb, table)
    units = (desc["ProvisionedThroughput"]["ReadCapacityUnits"],
             desc["ProvisionedThroughput"]["WriteCapacityUnits"])
    assert units == (1, 1), f"the accepted table reads back (read, write) units {units!r}"

    ddb.put_item(TableName=table, Item={"sku": {"S": "s-9"}, "qty": {"N": "4"}})
    item = ddb.get_item(TableName=table, Key={"sku": {"S": "s-9"}}, ConsistentRead=True).get("Item")
    assert item == {"sku": {"S": "s-9"}, "qty": {"N": "4"}}, (
        f"an item written at one read unit reads back as {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
