"""create-table-billing-mode-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-table-billing-mode-outside-enum-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """BillingMode is a case-sensitive enum: a camel-cased spelling is refused and no table appears,
    while PAY_PER_REQUEST under the same name yields an on-demand table that serves reads and writes.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-bm-enum-")
    spec = {
        "TableName": name,
        "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    # Net for a create that should be refused: a target that accepts it leaves a table behind.
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    got = _refusal(lambda: ddb.create_table(BillingMode="PayPerRequest", **spec))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'PayPerRequest' at 'billingMode' failed to satisfy "
        "constraint: Member must satisfy enum value set: [PROVISIONED, PAY_PER_REQUEST]",
    ), f"camel-cased BillingMode answered {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=name))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {name} not found",
    ), f"after the refused create, DescribeTable answered {absent!r}"

    ddb.create_table(BillingMode="PAY_PER_REQUEST", **spec)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    table = ddb.describe_table(TableName=name)["Table"]
    assert table["TableStatus"] == "ACTIVE", f"table status is {table['TableStatus']!r}"
    mode = table.get("BillingModeSummary", {}).get("BillingMode")
    assert mode == "PAY_PER_REQUEST", f"BillingModeSummary reports {mode!r}"
    throughput = table["ProvisionedThroughput"]
    units = (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"])
    assert units == (0, 0), f"an on-demand table reports provisioned units {units!r}"

    ddb.put_item(TableName=name, Item={"id": {"S": "row-1"}, "qty": {"N": "7"}})
    item = ddb.get_item(TableName=name, Key={"id": {"S": "row-1"}}, ConsistentRead=True).get("Item")
    assert item == {"id": {"S": "row-1"}, "qty": {"N": "7"}}, f"read back {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
