"""update-table-gsi-read-capacity-below-one-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-gsi-read-capacity-below-one-rejected"
GROUP = "update-table"
SERVICES = ["dynamodb"]
INDEX = "by-region"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; acceptance raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _settled(ddb, table: str, budget_s: float = 420.0) -> dict:
    """DescribeTable's Table once the table and every global index are ACTIVE; raises on budget."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        states = [g["IndexStatus"] for g in desc.get("GlobalSecondaryIndexes") or []]
        if desc["TableStatus"] == "ACTIVE" and all(s == "ACTIVE" for s in states):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"table {desc['TableStatus']!r} with index states {states!r} after {budget_s}s"
            )
        time.sleep(5)


def _index_units(desc: dict) -> tuple:
    """(read, write) units of the check's global index in a DescribeTable Table."""
    found = [g for g in desc.get("GlobalSecondaryIndexes") or [] if g["IndexName"] == INDEX]
    assert len(found) == 1, f"expected one index named {INDEX!r}, table lists {found!r}"
    pt = found[0]["ProvisionedThroughput"]
    return pt["ReadCapacityUnits"], pt["WriteCapacityUnits"]


def _drop(ddb, table: str) -> None:
    """Delete ``table`` once it can be deleted and wait until DynamoDB reports it gone."""
    try:
        _settled(ddb, table)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a global index update with ReadCapacityUnits 0 and leaves the index's
    throughput as it was, while the same update with ReadCapacityUnits 1 is applied to the index.
    """
    ddb = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-gsircu-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "order", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "order", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        GlobalSecondaryIndexes=[{
            "IndexName": INDEX,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 1},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    before = _index_units(_settled(ddb, table))
    assert before == (2, 1), f"the new index reads back (read, write) units {before!r}"

    def update(read_units: int):
        return ddb.update_table(TableName=table, GlobalSecondaryIndexUpdates=[{"Update": {
            "IndexName": INDEX,
            "ProvisionedThroughput": {"ReadCapacityUnits": read_units, "WriteCapacityUnits": 1},
        }}])

    got = _refusal(lambda: update(0))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '0' at "
        "'globalSecondaryIndexUpdates.1.member.update.provisionedThroughput.readCapacityUnits' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    ), f"an index update to ReadCapacityUnits 0 was answered with {got!r}"

    kept = _index_units(_settled(ddb, table))
    assert kept == (2, 1), f"after the refused update the index reads back units {kept!r}"

    update(1)
    # The change applies in the background; poll until it is visible and the index is ACTIVE.
    deadline = time.monotonic() + 420.0
    while True:
        after = _index_units(_settled(ddb, table))
        if after == (1, 1) or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert after == (1, 1), f"after the accepted update the index reads back units {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
