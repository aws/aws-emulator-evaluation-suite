"""update-table-gsi-throughput-equal-to-current-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-gsi-throughput-equal-to-current-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

_INDEX = "by-region"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _settled_index(ddb, table: str, budget_s: float = 300.0) -> dict:
    """The index description once table and index read ACTIVE; raises on timeout."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = ddb.describe_table(TableName=table)["Table"]
        index = last["GlobalSecondaryIndexes"][0]
        if last["TableStatus"] == "ACTIVE" and index["IndexStatus"] == "ACTIVE":
            return index
        time.sleep(2)
    raise AssertionError(f"table and index not ACTIVE within {budget_s}s; last status {last!r}")


def _units(index: dict) -> tuple[int, int]:
    pt = index["ProvisionedThroughput"]
    return pt["ReadCapacityUnits"], pt["WriteCapacityUnits"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a global secondary index throughput update equal to the index's current
    value and leaves it as it was, while a changed value is applied and then becomes the new floor.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateTable.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-gsiunits-")

    def gsi_update(units: int):
        return lambda: ddb.update_table(TableName=table, GlobalSecondaryIndexUpdates=[{"Update": {
            "IndexName": _INDEX,
            "ProvisionedThroughput": {"ReadCapacityUnits": units, "WriteCapacityUnits": units},
        }}])

    ddb.create_table(
        TableName=table,
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    before = _settled_index(ddb, table)
    assert _units(before) == (1, 1), f"index created at 1/1 reads {_units(before)!r}"

    got = _refusal(gsi_update(1))
    expected_first = (
        f"The provisioned throughput for the index {_INDEX} will not change. The requested "
        f"value equals the current value. Current ReadCapacityUnits provisioned for index "
        f"{_INDEX}: 1. Requested ReadCapacityUnits: 1. Current WriteCapacityUnits "
        f"provisioned for index {_INDEX}: 1. Requested WriteCapacityUnits: 1. "
        f"Refer to the Amazon DynamoDB Developer Guide for current limits and how to request "
        f"higher limits."
    )
    assert got == ("ValidationException", expected_first), (
        f"an index update equal to the current 1/1 must be refused as a no-op, got {got!r}"
    )
    unchanged = _settled_index(ddb, table)
    assert _units(unchanged) == (1, 1), (
        f"the refused update must leave the index at 1/1, DescribeTable reads {_units(unchanged)!r}"
    )

    # The legal neighbour: a changed value is accepted and read back.
    accepted = gsi_update(2)()
    assert accepted["TableDescription"]["TableName"] == table, (
        f"UpdateTable answered for {accepted['TableDescription']['TableName']!r}"
    )
    raised = _settled_index(ddb, table)
    assert _units(raised) == (2, 2), (
        f"after the accepted update the index must read 2/2, DescribeTable reads {_units(raised)!r}"
    )

    again = _refusal(gsi_update(2))
    expected_again = (
        f"The provisioned throughput for the index {_INDEX} will not change. The requested "
        f"value equals the current value. Current ReadCapacityUnits provisioned for index "
        f"{_INDEX}: 2. Requested ReadCapacityUnits: 2. Current WriteCapacityUnits "
        f"provisioned for index {_INDEX}: 2. Requested WriteCapacityUnits: 2. "
        f"Refer to the Amazon DynamoDB Developer Guide for current limits and how to request "
        f"higher limits."
    )
    assert again == ("ValidationException", expected_again), (
        f"once raised, repeating 2/2 must be refused as a no-op naming the new value, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
