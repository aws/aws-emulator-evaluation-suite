"""update-item-lsi-sort-key-over-1024-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-lsi-sort-key-over-1024-bytes-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_INDEX = "by-label"


def _refusal(fn):
    """(Error.Code, Error.Message) that fn raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _delete_table(ddb, name):
    """Delete the table, accepting only its absence, then wait until it is gone."""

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
    """A String LSI sort key, a non-key attribute of the table, is bounded at 1024 bytes: UpdateItem
    setting it to 1024 bytes is indexed, to 1025 bytes is refused and leaves the item and index as they were.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-lsisk-")
    ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "doc", "KeyType": "HASH"},
            {"AttributeName": "rev", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "doc", "AttributeType": "S"},
            {"AttributeName": "rev", "AttributeType": "S"},
            {"AttributeName": "label", "AttributeType": "S"},
        ],
        LocalSecondaryIndexes=[
            {
                "IndexName": _INDEX,
                "KeySchema": [
                    {"AttributeName": "doc", "KeyType": "HASH"},
                    {"AttributeName": "label", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    key = {"doc": {"S": "spec"}, "rev": {"S": "r1"}}
    ddb.put_item(TableName=table, Item={**key, "label": {"S": "draft"}})
    at_limit = "m" * 1024
    over_limit = "q" * 1025

    def relabel(value):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET label = :l",
            ExpressionAttributeValues={":l": {"S": value}},
        )

    relabel(at_limit)

    def index_labels():
        items = ddb.query(
            TableName=table,
            IndexName=_INDEX,
            KeyConditionExpression="doc = :d",
            ExpressionAttributeValues={":d": {"S": "spec"}},
            ConsistentRead=True,
        )["Items"]
        return [i["label"]["S"] for i in items]

    labels = index_labels()
    assert labels == [at_limit], f"a 1024-byte LSI sort key is indexed; index labels have lengths {[len(x) for x in labels]!r}"

    got = _refusal(lambda: relabel(over_limit))
    expected = (
        "ValidationException",
        "One or more parameter values were invalid: Size limit exceeded for Index Key label "
        f"Actual Size: 1025 bytes Max Size: 1024 bytes IndexName: {_INDEX}",
    )
    assert got == expected, f"a 1025-byte LSI sort key: expected {expected!r}, got {got!r}"

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["label"]["S"]
    assert stored == at_limit, f"the refused update changed the item: label is now {len(stored)} bytes"
    labels = index_labels()
    assert labels == [at_limit], f"the refused update changed the index: label lengths {[len(x) for x in labels]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
