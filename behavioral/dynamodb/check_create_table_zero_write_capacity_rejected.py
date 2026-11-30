"""create-table-zero-write-capacity-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-zero-write-capacity-rejected"
GROUP = "provisioned-throughput"
SERVICES = ["dynamodb"]

_GONE = ("ResourceNotFoundException",)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` if it exists and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _spec(name: str, wcu: int) -> dict:
    return {
        "TableName": name,
        "KeySchema": [{"AttributeName": "acct", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "acct", "AttributeType": "S"}],
        "BillingMode": "PROVISIONED",
        "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": wcu},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A provisioned CreateTable with WriteCapacityUnits 0, below the minimum of 1, is refused
    with ValidationException and creates nothing; the same table at 1 WCU is created ACTIVE.
    """
    ddb = ctx.client("dynamodb")
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-wcu0-")
    # Registered before the refused create: a target that accepts it leaves a table behind.
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))

    got = _refusal(lambda: raw.create_table(**_spec(name, 0)))
    want = (
        "ValidationException",
        "1 validation error detected: Value '0' at 'provisionedThroughput.writeCapacityUnits' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    )
    assert got == want, f"CreateTable with WCU 0 answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=name))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {name} not found",
    ), f"after the refused create DescribeTable answered {absent!r}, expected not-found"

    created = ddb.create_table(**_spec(name, 1))["TableDescription"]
    assert created["ProvisionedThroughput"]["WriteCapacityUnits"] == 1, (
        f"CreateTable at 1 WCU echoed {created['ProvisionedThroughput']!r}"
    )
    deadline = time.monotonic() + 180
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"table at 1 WCU never reached ACTIVE: {table['TableStatus']!r}")
        time.sleep(2)
    throughput = table["ProvisionedThroughput"]
    assert (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"]) == (1, 1), (
        f"DescribeTable reports throughput {throughput!r}, expected 1 RCU and 1 WCU"
    )

    ddb.put_item(TableName=name, Item={"acct": {"S": "a-1"}, "note": {"S": "one write unit"}})
    item = ddb.get_item(TableName=name, Key={"acct": {"S": "a-1"}}, ConsistentRead=True).get("Item")
    assert item == {"acct": {"S": "a-1"}, "note": {"S": "one write unit"}}, (
        f"the 1-WCU table did not serve back the written item: {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
