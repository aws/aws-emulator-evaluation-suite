"""gsi-write-capacity-update-below-one-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gsi-write-capacity-update-below-one-rejected"
GROUP = "gsi-validation"
SERVICES = ["dynamodb"]

_INDEX_WAIT_S = 600.0


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` once it is ACTIVE and wait until it is gone; absent already is fine."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "DELETING":
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )
        ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _index_once_active(ddb, table: str, index: str) -> dict:
    """The named index's description once it and its table are ACTIVE."""
    deadline = time.monotonic() + _INDEX_WAIT_S
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        match = [g for g in desc.get("GlobalSecondaryIndexes", []) if g["IndexName"] == index]
        assert len(match) == 1, f"DescribeTable lists {len(match)} indexes named {index!r}"
        if desc["TableStatus"] == "ACTIVE" and match[0]["IndexStatus"] == "ACTIVE":
            return match[0]
        assert time.monotonic() < deadline, (
            f"table {desc['TableStatus']!r}, index {match[0]['IndexStatus']!r} did not settle"
        )
        time.sleep(2)


def _capacity(index: dict) -> tuple[int, int]:
    pt = index["ProvisionedThroughput"]
    return pt["ReadCapacityUnits"], pt["WriteCapacityUnits"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating a provisioned global secondary index to 0 write capacity units is refused and
    leaves its capacity as it was, while the boundary value 1 is accepted and described back."""
    ddb = ctx.client("dynamodb")
    # The SDK enforces the capacity minimum itself; this client lets the service answer.
    wire = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-gsiwcu-")
    index = "by-owner"

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "owner", "AttributeType": "S"},
        ],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        GlobalSecondaryIndexes=[{
            "IndexName": index,
            "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 2},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    before = _index_once_active(ddb, table, index)
    assert _capacity(before) == (2, 2), f"the new index has capacity {_capacity(before)!r}"

    got = _refusal(lambda: wire.update_table(
        TableName=table,
        GlobalSecondaryIndexUpdates=[{"Update": {
            "IndexName": index,
            "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 0},
        }}],
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '0' at"
        " 'globalSecondaryIndexUpdates.1.member.update.provisionedThroughput.writeCapacityUnits'"
        " failed to satisfy constraint: Member must have value greater than or equal to 1",
    )
    assert got == want, f"WriteCapacityUnits 0 on the index gave {got!r}, expected {want!r}"

    unchanged = _index_once_active(ddb, table, index)
    assert _capacity(unchanged) == (2, 2), (
        f"after the refused update the index capacity is {_capacity(unchanged)!r}, expected (2, 2)"
    )

    ddb.update_table(
        TableName=table,
        GlobalSecondaryIndexUpdates=[{"Update": {
            "IndexName": index,
            "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 1},
        }}],
    )
    lowered = _index_once_active(ddb, table, index)
    assert _capacity(lowered) == (2, 1), (
        f"after updating to 1 write unit the index capacity is {_capacity(lowered)!r}, expected (2, 1)"
    )
    base = ddb.describe_table(TableName=table)["Table"]["ProvisionedThroughput"]
    assert (base["ReadCapacityUnits"], base["WriteCapacityUnits"]) == (1, 1), (
        f"an index-only update changed the table capacity to {base!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
