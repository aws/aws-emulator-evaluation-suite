"""create-table-key-type-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-key-type-outside-enum-rejected"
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
    """CreateTable refuses a KeySchema KeyType that is the lowercase spelling of HASH and creates
    nothing, while the same request with KeyType HASH yields a table keyed on that attribute.
    """
    ddb = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-ktenum-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    def create(key_type: str):
        return ddb.create_table(
            TableName=table,
            AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "acct", "KeyType": key_type}],
            BillingMode="PAY_PER_REQUEST",
            Tags=labels,
        )

    got = _refusal(lambda: create("hash"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'hash' at 'keySchema.1.member.keyType' failed to "
        "satisfy constraint: Member must satisfy enum value set: [HASH, RANGE]",
    ), f"a lowercase KeyType was answered with {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=table))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {table} not found",
    ), f"after the refused create, DescribeTable answered {absent!r}"

    create("HASH")
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    desc = _await_active(ddb, table)
    assert desc["KeySchema"] == [{"AttributeName": "acct", "KeyType": "HASH"}], (
        f"the accepted table reads back KeySchema {desc['KeySchema']!r}"
    )

    ddb.put_item(TableName=table, Item={"acct": {"S": "a-1"}, "note": {"S": "kept"}})
    item = ddb.get_item(TableName=table, Key={"acct": {"S": "a-1"}}, ConsistentRead=True).get("Item")
    assert item == {"acct": {"S": "a-1"}, "note": {"S": "kept"}}, (
        f"an item written to the accepted table reads back as {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
