"""update-item-increment-on-large-item-throttled-at-one-wcu-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-increment-on-large-item-throttled-at-one-wcu-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

# Roughly 372 KB of item, so each write to it is billed about 372 WCU against a 1 WCU table.
_BODY = "q" * 380_000
_ITEM_WCU = 372.0
# Twelve such writes are far beyond the 300 seconds of unused capacity DynamoDB retains for bursts.
_MAX_INCREMENTS = 12
_THROTTLED = (
    "The level of configured provisioned throughput for the table was exceeded. "
    "Consider increasing your provisioning level with the UpdateTable API."
)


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


def _bump(ddb, table: str, key: str):
    return ddb.update_item(
        TableName=table,
        Key={"pk": {"S": key}},
        UpdateExpression="ADD tally :inc",
        ExpressionAttributeValues={":inc": {"N": "1"}},
        ReturnConsumedCapacity="TOTAL",
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An UpdateItem on a large item bills its full size, so on a 1-WCU table small increments soon
    meet ProvisionedThroughputExceededException naming the table; the refused increment is not
    applied and the stored tally equals the accepted increments.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-write-operations.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/burst-adaptive-capacity.html
    """
    # Throttles must reach the check rather than be absorbed by SDK retries.
    once = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-uiwcu-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    # Legal neighbour: the same increment on a tiny item costs one unit and is accepted.
    small = _bump(once, table, "tiny")
    assert small["ConsumedCapacity"]["CapacityUnits"] == 1.0, (
        f"an increment on a tiny item was billed {small['ConsumedCapacity']!r}, expected 1.0 unit"
    )

    seeded = ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "bulky"}, "tally": {"N": "0"}, "body": {"S": _BODY}},
        ReturnConsumedCapacity="TOTAL",
    )
    assert seeded["ConsumedCapacity"]["CapacityUnits"] == _ITEM_WCU, (
        f"writing the large item was billed {seeded['ConsumedCapacity']!r}, expected {_ITEM_WCU}"
    )

    accepted = 0
    refusal = None
    for _ in range(_MAX_INCREMENTS):
        try:
            resp = _bump(once, table, "bulky")
        except ClientError as exc:
            refusal = exc.response
            break
        accepted += 1
        billed = resp["ConsumedCapacity"]["CapacityUnits"]
        assert billed == _ITEM_WCU, (
            f"increment {accepted} on the large item was billed {billed!r}, expected the full "
            f"item size of {_ITEM_WCU} units"
        )

    assert accepted >= 1, (
        "the first increment on the ~372 KB item was refused on a fresh 1-WCU table, so its "
        f"billed size was never returned: {refusal!r}"
    )
    assert refusal is not None, (
        f"all {_MAX_INCREMENTS} increments on a ~{_ITEM_WCU:.0f} KB item were accepted by a "
        f"table provisioned at 1 WCU"
    )
    error = refusal["Error"]
    assert error["Code"] == "ProvisionedThroughputExceededException", (
        f"the over-capacity increment was refused with {error['Code']!r}"
    )
    assert error["Message"] == _THROTTLED, f"the refusal message was {error['Message']!r}"
    reasons = [(r.get("reason"), r.get("resource")) for r in refusal.get("ThrottlingReasons", [])]
    assert reasons == [("TableWriteProvisionedThroughputExceeded", table_arn)], (
        f"ThrottlingReasons were {[r for r, _ in reasons]!r} naming "
        f"{sum(1 for _, a in reasons if a == table_arn)} of {len(reasons)} entries as this table; "
        "expected one TableWriteProvisionedThroughputExceeded entry for the table"
    )

    stored = ddb.get_item(
        TableName=table, Key={"pk": {"S": "bulky"}}, ConsistentRead=True,
        ProjectionExpression="tally",
    )["Item"]
    assert stored["tally"] == {"N": str(accepted)}, (
        f"the large item's tally is {stored['tally']!r} after {accepted} accepted increments and "
        "one refused; a throttled UpdateItem must change nothing"
    )
    tiny = ddb.get_item(TableName=table, Key={"pk": {"S": "tiny"}}, ConsistentRead=True)["Item"]
    assert tiny["tally"] == {"N": "1"}, f"the tiny item's tally is {tiny['tally']!r}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
