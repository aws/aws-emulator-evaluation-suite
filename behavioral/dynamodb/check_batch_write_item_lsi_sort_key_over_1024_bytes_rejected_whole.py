"""batch-write-item-lsi-sort-key-over-1024-bytes-rejected-whole."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-lsi-sort-key-over-1024-bytes-rejected-whole"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]


def _error_of(fn):
    """The (code, message) pair fn's refusal carries; fn succeeding is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the batch was expected to be refused but was accepted: {answer!r}")


def _table_teardown(ddb, name):
    """DeleteTable that only tolerates a missing table, then waits for it to disappear."""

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
    """One BatchWriteItem put whose String LSI sort key is 1025 bytes refuses the whole batch, so its
    valid neighbour is not written either; the same batch at 1024 bytes writes both items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-lsibw-")
    ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "shelf", "KeyType": "HASH"},
            {"AttributeName": "slot", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "shelf", "AttributeType": "S"},
            {"AttributeName": "slot", "AttributeType": "S"},
            {"AttributeName": "title", "AttributeType": "S"},
        ],
        LocalSecondaryIndexes=[
            {
                "IndexName": "by-title",
                "KeySchema": [
                    {"AttributeName": "shelf", "KeyType": "HASH"},
                    {"AttributeName": "title", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_table_teardown(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def batch(shelf, long_title):
        return ddb.batch_write_item(
            RequestItems={
                table: [
                    {"PutRequest": {"Item": {"shelf": {"S": shelf}, "slot": {"S": "a"}, "title": {"S": "short"}}}},
                    {"PutRequest": {"Item": {"shelf": {"S": shelf}, "slot": {"S": "b"}, "title": {"S": long_title}}}},
                ]
            }
        )

    def slots(shelf):
        items = ddb.query(
            TableName=table,
            KeyConditionExpression="shelf = :s",
            ExpressionAttributeValues={":s": {"S": shelf}},
            ConsistentRead=True,
        )["Items"]
        return [i["slot"]["S"] for i in items]

    accepted = batch("left", "k" * 1024)
    assert not accepted.get("UnprocessedItems"), f"the control batch left work unprocessed: {accepted['UnprocessedItems']!r}"
    assert slots("left") == ["a", "b"], f"the 1024-byte batch writes both items, got slots {slots('left')!r}"

    got = _error_of(lambda: batch("right", "z" * 1025))
    expected = (
        "ValidationException",
        "One or more parameter values were invalid: Size limit exceeded for Index Key title "
        "Actual Size: 1025 bytes Max Size: 1024 bytes IndexName: by-title",
    )
    assert got == expected, f"a 1025-byte LSI sort key in a batch: expected {expected!r}, got {got!r}"
    assert slots("right") == [], f"the refused batch wrote items anyway: slots {slots('right')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
