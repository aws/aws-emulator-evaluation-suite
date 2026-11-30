"""delete-item-of-large-item-on-drained-one-wcu-table-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-of-large-item-on-drained-one-wcu-table-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

_FILL = "w" * 380_000
_MAX_PUTS = 12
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteItem bills one unit per started KB of the item it removes, so once large writes drain a
    1-WCU table a large delete is refused with ProvisionedThroughputExceededException naming the
    table and the item survives, while a small delete earlier succeeded.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-write-operations.html
    """
    once = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    ddb = ctx.client("dynamodb")

    # The billed size of a large delete, read on an on-demand table that never throttles.
    meter = ctx.unique_name("sim2real-dimtr-")
    ddb.create_table(
        TableName=meter,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=meter), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=meter, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    cobble = {"pk": {"S": "cobble"}, "fill": {"S": _FILL}}
    # Item size is the UTF-8 length of every attribute name and string value.
    size = sum(len(name) + len(value["S"]) for name, value in cobble.items())
    units = float(-(-size // 1024))
    wrote = ddb.put_item(TableName=meter, Item=cobble, ReturnConsumedCapacity="TOTAL")
    assert wrote["ConsumedCapacity"]["CapacityUnits"] == units, (
        f"writing a {size}-byte item was billed {wrote['ConsumedCapacity']!r}, expected {units}"
    )
    removed = ddb.delete_item(
        TableName=meter, Key={"pk": {"S": "cobble"}}, ReturnConsumedCapacity="TOTAL"
    )
    assert removed["ConsumedCapacity"]["CapacityUnits"] == units, (
        f"deleting a {size}-byte item was billed {removed['ConsumedCapacity']!r}, expected the "
        f"item's size of {units} units"
    )
    left = ddb.get_item(TableName=meter, Key={"pk": {"S": "cobble"}}, ConsistentRead=True)
    assert "Item" not in left, "the large item is still readable after its delete succeeded"

    table = ctx.unique_name("sim2real-diwcu-")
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

    # Legal neighbour: removing a small item costs one unit and succeeds.
    ddb.put_item(TableName=table, Item={"pk": {"S": "pebble"}})
    gone = once.delete_item(TableName=table, Key={"pk": {"S": "pebble"}}, ReturnConsumedCapacity="TOTAL")
    assert gone["ConsumedCapacity"]["CapacityUnits"] == 1.0, (
        f"deleting a small item was billed {gone['ConsumedCapacity']!r}, expected 1.0 unit"
    )
    after = ddb.get_item(TableName=table, Key={"pk": {"S": "pebble"}}, ConsistentRead=True)
    assert "Item" not in after, "the small item is still readable after its delete succeeded"

    ddb.put_item(TableName=table, Item={"pk": {"S": "boulder"}, "fill": {"S": _FILL}})

    # Large writes until the table refuses one, so its capacity is spent.
    drained = None
    for i in range(_MAX_PUTS):
        try:
            once.put_item(TableName=table, Item={"pk": {"S": f"rock-{i:02d}"}, "fill": {"S": _FILL}})
        except ClientError as exc:
            drained = exc.response["Error"]["Code"]
            break
    assert drained == "ProvisionedThroughputExceededException", (
        f"{_MAX_PUTS} writes of ~372 KB to a 1-WCU table ended with {drained!r}, expected a "
        "ProvisionedThroughputExceededException"
    )

    try:
        result = once.delete_item(TableName=table, Key={"pk": {"S": "boulder"}})
    except ClientError as exc:
        refusal = exc.response
    else:
        raise AssertionError(
            f"deleting a ~372 KB item from a drained 1-WCU table succeeded: {result!r}"
        )
    error = refusal["Error"]
    assert error["Code"] == "ProvisionedThroughputExceededException", (
        f"the over-capacity delete was refused with {error['Code']!r}"
    )
    assert error["Message"] == _THROTTLED, f"the refusal message was {error['Message']!r}"
    reasons = [(r.get("reason"), r.get("resource")) for r in refusal.get("ThrottlingReasons", [])]
    assert reasons == [("TableWriteProvisionedThroughputExceeded", table_arn)], (
        f"ThrottlingReasons were {[r for r, _ in reasons]!r} naming "
        f"{sum(1 for _, a in reasons if a == table_arn)} of {len(reasons)} entries as this table; "
        "expected one TableWriteProvisionedThroughputExceeded entry for the table"
    )

    kept = ddb.get_item(
        TableName=table, Key={"pk": {"S": "boulder"}}, ConsistentRead=True, ProjectionExpression="pk"
    )
    assert kept.get("Item") == {"pk": {"S": "boulder"}}, (
        f"the large item read back as {sorted(kept.get('Item', {}))!r} after its delete was "
        "refused; a throttled DeleteItem must leave the item in place"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
