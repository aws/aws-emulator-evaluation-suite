"""update-table-gsi-create-zero-write-capacity-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-gsi-create-zero-write-capacity-rejected"
GROUP = "indexes"
SERVICES = ["dynamodb"]

INDEX = "by-region"
ATTRS = [
    {"AttributeName": "acct", "AttributeType": "S"},
    {"AttributeName": "region", "AttributeType": "S"},
]


def _refusal(call):
    """``(code, message)`` from the ClientError ``call()`` raises; acceptance is a failure."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted but should have been refused: {outcome!r}")


def _table_active(ddb, table, *, wait_s=180):
    """Poll until the table itself is ACTIVE; return its description."""
    deadline = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table not ACTIVE after {wait_s}s: {desc['TableStatus']!r}")
        time.sleep(2)


def _index_gone(ddb, table, *, wait_s=180):
    """Poll until DescribeTable lists no index; return the description."""
    deadline = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        if not desc.get("GlobalSecondaryIndexes"):
            return desc
        if time.monotonic() > deadline:
            states = [(i["IndexName"], i["IndexStatus"]) for i in desc["GlobalSecondaryIndexes"]]
            raise AssertionError(f"index still listed {wait_s}s after its delete: {states!r}")
        time.sleep(2)


def _drop_table(ddb, table):
    """Remove any index still on the table, then the table, waiting until each is gone."""
    try:
        desc = _table_active(ddb, table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for idx in desc.get("GlobalSecondaryIndexes", []):
        if idx["IndexStatus"] != "DELETING":
            ddb.update_table(
                TableName=table,
                GlobalSecondaryIndexUpdates=[{"Delete": {"IndexName": idx["IndexName"]}}],
            )
    _index_gone(ddb, table)
    ddb.delete_table(TableName=table)
    deadline = time.monotonic() + 90
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("table still present 90s after DeleteTable")
        time.sleep(2)


def _create_index(wcu):
    return [
        {
            "Create": {
                "IndexName": INDEX,
                "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
                "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": wcu},
            }
        }
    ]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a provisioned table, an UpdateTable that creates an index with 0 write capacity units is
    refused and adds no index; the same create with 1 unit is accepted and lists the index.
    """
    ddb = ctx.client("dynamodb")
    # The SDK refuses 0 locally; the service's own answer is what is graded.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-gsiwcu-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        AttributeDefinitions=ATTRS[:1],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _table_active(ddb, table)

    got = _refusal(
        lambda: raw.update_table(
            TableName=table, AttributeDefinitions=ATTRS, GlobalSecondaryIndexUpdates=_create_index(0)
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value '0' at "
        "'globalSecondaryIndexUpdates.1.member.create.provisionedThroughput.writeCapacityUnits' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    desc = ddb.describe_table(TableName=table)["Table"]
    assert desc["TableStatus"] == "ACTIVE", f"a refused update left the table {desc['TableStatus']!r}"
    assert "GlobalSecondaryIndexes" not in desc, (
        f"a refused create must add no index; found {desc['GlobalSecondaryIndexes']!r}"
    )

    ddb.update_table(
        TableName=table, AttributeDefinitions=ATTRS, GlobalSecondaryIndexUpdates=_create_index(1)
    )
    desc = ddb.describe_table(TableName=table)["Table"]
    listed = {i["IndexName"]: i for i in desc.get("GlobalSecondaryIndexes", [])}
    assert set(listed) == {INDEX}, f"the accepted create should list {INDEX!r}; listed {sorted(listed)!r}"
    tp = listed[INDEX]["ProvisionedThroughput"]
    assert (tp["ReadCapacityUnits"], tp["WriteCapacityUnits"]) == (1, 1), f"index throughput {tp!r}"
    assert listed[INDEX]["KeySchema"] == [{"AttributeName": "region", "KeyType": "HASH"}], (
        f"index key schema {listed[INDEX]['KeySchema']!r}"
    )

    # An index that is still building may be deleted; it then leaves the table entirely.
    _table_active(ddb, table)
    ddb.update_table(TableName=table, GlobalSecondaryIndexUpdates=[{"Delete": {"IndexName": INDEX}}])
    desc = _index_gone(ddb, table)
    assert "GlobalSecondaryIndexes" not in desc, f"index still described: {desc.get('GlobalSecondaryIndexes')!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
