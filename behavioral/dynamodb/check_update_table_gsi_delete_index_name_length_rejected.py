"""update-table-gsi-delete-index-name-length-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-gsi-delete-index-name-length-rejected"
GROUP = "secondary-indexes"
SERVICES = ["dynamodb"]

_INDEX = "byr"  # exactly the 3-character minimum, so the accepted delete sits on the boundary


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until it is gone; not-found means already deleted."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _settled(ddb, name: str, budget_s: float = 270.0) -> dict:
    """The table once it and every index on it are ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        statuses = [g["IndexStatus"] for g in table.get("GlobalSecondaryIndexes", [])]
        if table["TableStatus"] == "ACTIVE" and all(s == "ACTIVE" for s in statuses):
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"table {table['TableStatus']!r} with indexes {statuses!r} did not settle"
            )
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GSI Delete naming an index of 2 or of 256 characters is refused with ValidationException
    and the index survives; deleting the real 3-character index is accepted and removes it.
    """
    ddb = ctx.client("dynamodb")
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-gsidel-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    _settled(ddb, name)

    for bad, bound in (("by", "greater than or equal to 3"), ("r" * 256, "less than or equal to 255")):
        got = _refusal(lambda b=bad: raw.update_table(
            TableName=name, GlobalSecondaryIndexUpdates=[{"Delete": {"IndexName": b}}],
        ))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at "
            f"'globalSecondaryIndexUpdates.1.member.delete.indexName' failed to satisfy "
            f"constraint: Member must have length {bound}",
        )
        assert got == want, f"Delete of a {len(bad)}-char index name answered {got!r}, expected {want!r}"

    kept = ddb.describe_table(TableName=name)["Table"]
    names = [g["IndexName"] for g in kept.get("GlobalSecondaryIndexes", [])]
    assert names == [_INDEX] and kept["TableStatus"] == "ACTIVE", (
        f"after the refused deletes the table is {kept['TableStatus']!r} with indexes {names!r}"
    )

    ddb.update_table(TableName=name, GlobalSecondaryIndexUpdates=[{"Delete": {"IndexName": _INDEX}}])
    deadline = time.monotonic() + 270
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        left = [g["IndexName"] for g in table.get("GlobalSecondaryIndexes", [])]
        if not left and table["TableStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"index delete did not complete: table {table['TableStatus']!r}, {left!r}")
        time.sleep(3)

    gone = _refusal(lambda: ddb.query(
        TableName=name, IndexName=_INDEX, KeyConditionExpression="#r = :r",
        ExpressionAttributeNames={"#r": "region"}, ExpressionAttributeValues={":r": {"S": "west"}},
    ))
    assert gone == (
        "ValidationException", f"The table does not have the specified index: {_INDEX}",
    ), f"querying the deleted index answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
