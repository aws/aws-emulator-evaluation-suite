"""create-table-lsi-key-type-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-lsi-key-type-outside-enum-rejected"
GROUP = "create-table"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; acceptance raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _await_active(ddb, table: str, budget_s: float = 240.0) -> dict:
    """DescribeTable's Table once its status is ACTIVE; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {desc['TableStatus']!r} for {budget_s}s")
        time.sleep(3)


def _drop(ddb, table: str) -> None:
    """Delete ``table`` once it can be deleted and wait until DynamoDB reports it gone."""
    try:
        _await_active(ddb, table)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2","concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTable refuses a local secondary index whose sort key carries KeyType SORT and creates
    nothing; with KeyType RANGE the index is built and a Query on it orders items by that key.
    """
    ddb = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-lsienum-")

    def create(index_key_type: str):
        return ddb.create_table(
            TableName=table,
            AttributeDefinitions=[
                {"AttributeName": "owner", "AttributeType": "S"},
                {"AttributeName": "seq", "AttributeType": "N"},
                {"AttributeName": "rank", "AttributeType": "N"},
            ],
            KeySchema=[
                {"AttributeName": "owner", "KeyType": "HASH"},
                {"AttributeName": "seq", "KeyType": "RANGE"},
            ],
            LocalSecondaryIndexes=[{
                "IndexName": "by-rank",
                "KeySchema": [
                    {"AttributeName": "owner", "KeyType": "HASH"},
                    {"AttributeName": "rank", "KeyType": index_key_type},
                ],
                "Projection": {"ProjectionType": "ALL"},
            }],
            BillingMode="PAY_PER_REQUEST",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    got = _refusal(lambda: create("SORT"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'SORT' at "
        "'localSecondaryIndexes.1.member.keySchema.2.member.keyType' failed to satisfy "
        "constraint: Member must satisfy enum value set: [HASH, RANGE]",
    ), f"an LSI sort key typed SORT was answered with {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=table))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {table} not found",
    ), f"after the refused create, DescribeTable answered {absent!r}"

    create("RANGE")
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    desc = _await_active(ddb, table)
    lsis = {i["IndexName"]: i["KeySchema"] for i in desc.get("LocalSecondaryIndexes") or []}
    assert lsis == {"by-rank": [
        {"AttributeName": "owner", "KeyType": "HASH"},
        {"AttributeName": "rank", "KeyType": "RANGE"},
    ]}, f"the accepted table reads back local indexes {lsis!r}"

    # seq order and rank order disagree, so the index order is visible.
    for seq, rank in ((1, 30), (2, 10), (3, 20)):
        ddb.put_item(TableName=table, Item={
            "owner": {"S": "o-1"}, "seq": {"N": str(seq)}, "rank": {"N": str(rank)},
        })
    page = ddb.query(
        TableName=table, IndexName="by-rank", ConsistentRead=True,
        KeyConditionExpression="#o = :o", ExpressionAttributeNames={"#o": "owner"},
        ExpressionAttributeValues={":o": {"S": "o-1"}},
    )
    order = [(i["rank"]["N"], i["seq"]["N"]) for i in page["Items"]]
    assert order == [("10", "2"), ("20", "3"), ("30", "1")], (
        f"a Query on the index returned (rank, seq) pairs {order!r}, expected ascending rank"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
