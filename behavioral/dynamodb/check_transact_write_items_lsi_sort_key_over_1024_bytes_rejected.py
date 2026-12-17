"""transact-write-items-lsi-sort-key-over-1024-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-lsi-sort-key-over-1024-bytes-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]


def _refused_with(fn):
    """Return (code, message, cancellation reasons) of the ClientError fn raises; raise if accepted."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response.get("CancellationReasons")
    raise AssertionError(f"the transaction should have been refused, it returned {reply!r}")


def _cleanup_table(ddb, name):
    """Remove the table; any error but its absence propagates. Waits until it is gone."""

    def undo() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    return undo


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A TransactWriteItems Put whose String LSI sort key is 1025 bytes cancels the transaction, naming
    a ValidationError for that action alone, and applies no write; at 1024 bytes it applies them all.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-lsitx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "team", "KeyType": "HASH"},
            {"AttributeName": "member", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "team", "AttributeType": "S"},
            {"AttributeName": "member", "AttributeType": "S"},
            {"AttributeName": "handle", "AttributeType": "S"},
        ],
        LocalSecondaryIndexes=[
            {
                "IndexName": "by-handle",
                "KeySchema": [
                    {"AttributeName": "team", "KeyType": "HASH"},
                    {"AttributeName": "handle", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def transact(team, handle):
        return ddb.transact_write_items(
            TransactItems=[
                {"Put": {"TableName": table, "Item": {"team": {"S": team}, "member": {"S": "m1"}, "handle": {"S": "ok"}}}},
                {"Put": {"TableName": table, "Item": {"team": {"S": team}, "member": {"S": "m2"}, "handle": {"S": handle}}}},
            ]
        )

    def members(team):
        rows = ddb.query(
            TableName=table,
            KeyConditionExpression="team = :t",
            ExpressionAttributeValues={":t": {"S": team}},
            ConsistentRead=True,
        )["Items"]
        return [r["member"]["S"] for r in rows]

    transact("blue", "h" * 1024)
    assert members("blue") == ["m1", "m2"], f"the 1024-byte transaction applies both puts, got {members('blue')!r}"

    got = _refused_with(lambda: transact("red", "w" * 1025))
    expected = (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons [None, ValidationError]",
        [
            {"Code": "None"},
            {
                "Code": "ValidationError",
                "Message": "One or more parameter values were invalid: Size limit exceeded for Index Key "
                "handle Actual Size: 1025 bytes Max Size: 1024 bytes IndexName: by-handle",
            },
        ],
    )
    assert got == expected, f"a 1025-byte LSI sort key in a transaction: expected {expected!r}, got {got!r}"
    assert members("red") == [], f"the refused transaction applied writes: members {members('red')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
