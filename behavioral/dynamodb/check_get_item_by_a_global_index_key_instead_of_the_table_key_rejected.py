"""get-item-by-a-global-index-key-instead-of-the-table-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-item-by-a-global-index-key-instead-of-the-table-key-rejected"
GROUP = "key-schema"
SERVICES = ["dynamodb"]

_GSI = "by-handle"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """GetItem takes the table's own primary key: a Key holding a global secondary index's key is
    refused, though a Query of that index finds the item and its table key then reads it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetItem.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-gikey-")

    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "account_no", "AttributeType": "S"},
            {"AttributeName": "handle", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "account_no", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _GSI,
            "KeySchema": [{"AttributeName": "handle", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, name))
    deadline = time.monotonic() + 300
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        if desc["TableStatus"] == "ACTIVE" and all(
            g["IndexStatus"] == "ACTIVE" for g in desc.get("GlobalSecondaryIndexes", [])
        ):
            break
        assert time.monotonic() < deadline, f"table not ACTIVE in 300s: {desc['TableStatus']!r}"
        time.sleep(2)

    item = {"account_no": {"S": "acct-0042"}, "handle": {"S": "otter"}, "tier": {"S": "gold"}}
    ddb.put_item(TableName=name, Item=item)

    deadline = time.monotonic() + 60
    while True:
        hits = ddb.query(
            TableName=name, IndexName=_GSI, KeyConditionExpression="handle = :h",
            ExpressionAttributeValues={":h": {"S": "otter"}},
        )["Items"]
        if hits:
            break
        assert time.monotonic() < deadline, "the item never appeared in the index"
        time.sleep(1)
    assert hits == [{"account_no": {"S": "acct-0042"}, "handle": {"S": "otter"}}], (
        f"the index Query returned {hits!r}"
    )

    got = _refusal(lambda: ddb.get_item(
        TableName=name, Key={"handle": {"S": "otter"}}, ConsistentRead=True
    ))
    assert got == ("ValidationException", "The provided key element does not match the schema"), (
        f"GetItem keyed by the index attribute answered {got!r}"
    )

    found = ddb.get_item(
        TableName=name, Key={"account_no": hits[0]["account_no"]}, ConsistentRead=True
    )
    assert found.get("Item") == item, (
        f"GetItem with the table key from the index returned {found.get('Item')!r}, expected {item!r}"
    )

    stored = ddb.scan(TableName=name, ConsistentRead=True)["Items"]
    assert stored == [item], f"after the refused read the table holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
