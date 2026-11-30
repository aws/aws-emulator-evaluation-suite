"""update-table-new-gsi-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-new-gsi-name-length-bounds-rejected"
GROUP = "gsi-validation"
SERVICES = ["dynamodb"]

# A new index backfills before it turns ACTIVE, and the table cannot be deleted meanwhile.
_INDEX_WAIT_S = 1500.0
_TEARDOWN_WAIT_S = 800.0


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
        _settled(ddb, name, _TEARDOWN_WAIT_S)
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )
        ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _settled(ddb, table: str, wait_s: float = _INDEX_WAIT_S) -> dict:
    """DescribeTable once the table and every index on it are ACTIVE."""
    deadline = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        statuses = [g["IndexStatus"] for g in desc.get("GlobalSecondaryIndexes", [])]
        if desc["TableStatus"] == "ACTIVE" and all(s == "ACTIVE" for s in statuses):
            return desc
        assert time.monotonic() < deadline, (
            f"table {desc['TableStatus']!r} with index states {statuses!r} did not settle"
        )
        time.sleep(2 if not statuses else 20)


def _new_index(name: str) -> list:
    return [{
        "Create": {
            "IndexName": name,
            "KeySchema": [{"AttributeName": "shelf", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }
    }]


def _query_index(ddb, table: str, index: str) -> list:
    """Poll the index until its eventually consistent view returns the shelf item."""
    deadline = time.monotonic() + 60
    while True:
        items = ddb.query(
            TableName=table, IndexName=index,
            KeyConditionExpression="shelf = :s",
            ExpressionAttributeValues={":s": {"S": "top"}},
        )["Items"]
        if items or time.monotonic() > deadline:
            return items
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses to create a global secondary index whose name is 2 or 256 characters
    long and adds none, and builds a queryable index whose name is exactly 255 characters."""
    ddb = ctx.client("dynamodb")
    # The SDK enforces the minimum name length itself; this client lets the service answer.
    wire = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-gsiname-")
    attrs = [
        {"AttributeName": "pk", "AttributeType": "S"},
        {"AttributeName": "shelf", "AttributeType": "S"},
    ]

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=attrs[:1],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    _settled(ddb, table)
    ddb.put_item(TableName=table, Item={"pk": {"S": "box-1"}, "shelf": {"S": "top"}})

    short = "ix"
    longest = "g" * 255
    too_long = "g" * 256

    got = _refusal(lambda: wire.update_table(
        TableName=table, AttributeDefinitions=attrs, GlobalSecondaryIndexUpdates=_new_index(short)
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{short}' at"
        " 'globalSecondaryIndexUpdates.1.member.create.indexName' failed to satisfy constraint:"
        " Member must have length greater than or equal to 3",
    )
    assert got == want, f"a 2-character index name gave {got!r}, expected {want!r}"

    got = _refusal(lambda: wire.update_table(
        TableName=table, AttributeDefinitions=attrs,
        GlobalSecondaryIndexUpdates=_new_index(too_long),
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at"
        " 'globalSecondaryIndexUpdates.1.member.create.indexName' failed to satisfy constraint:"
        " Member must have length less than or equal to 255",
    )
    assert got == want, f"a 256-character index name gave {got!r}, expected {want!r}"

    after = _settled(ddb, table)
    assert "GlobalSecondaryIndexes" not in after, (
        f"refused updates still left indexes {[g['IndexName'] for g in after['GlobalSecondaryIndexes']]!r}"
    )

    ddb.update_table(
        TableName=table, AttributeDefinitions=attrs, GlobalSecondaryIndexUpdates=_new_index(longest)
    )
    final = _settled(ddb, table)
    names = [g["IndexName"] for g in final.get("GlobalSecondaryIndexes", [])]
    assert names == [longest], (
        f"the table lists indexes of {[len(n) for n in names]!r} characters, expected one of 255"
    )
    items = _query_index(ddb, table, longest)
    assert items == [{"pk": {"S": "box-1"}, "shelf": {"S": "top"}}], (
        f"querying the 255-character index returned {items!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
