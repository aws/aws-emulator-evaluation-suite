"""get-item-keyed-by-a-gsi-attribute-rejected-while-the-index-finds-the-item."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-item-keyed-by-a-gsi-attribute-rejected-while-the-index-finds-the-item"
GROUP = "item-key-schema"
SERVICES = ["dynamodb"]

_INDEX = "by-handle"
_MEMBER = {"member": {"S": "m-100"}, "handle": {"S": "quiet-heron"}, "tier": {"S": "gold"}}


def _refusal(fn):
    """(code, message) of the refusal fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _await_active(ddb, name: str, budget_s: float = 300.0) -> None:
    """Poll DescribeTable until the table and every global secondary index are ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            table = ddb.describe_table(TableName=name)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            table = {"TableStatus": "NOT_VISIBLE"}
        if table["TableStatus"] == "ACTIVE" and all(
            ix["IndexStatus"] == "ACTIVE" for ix in table.get("GlobalSecondaryIndexes", [])
        ):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} and its index were not ACTIVE within {budget_s}s")
        time.sleep(1.0)


def _drop_table(ddb, name: str, budget_s: float = 300.0) -> None:
    """Delete the table once it leaves CREATING or UPDATING, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in ("ACTIVE", "DELETING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} stayed {status} for {budget_s}s; not deleted")
        time.sleep(1.0)
    if status == "ACTIVE":
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _index_hits(ddb, name: str, handle: str, budget_s: float = 60.0) -> list:
    """Query the index for ``handle`` until it answers an item; index reads are eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        items = ddb.query(
            TableName=name, IndexName=_INDEX, KeyConditionExpression="handle = :h",
            ExpressionAttributeValues={":h": {"S": handle}},
        )["Items"]
        if items:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"the index never returned an item for handle {handle!r} in {budget_s}s")
        time.sleep(1.0)


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """GetItem takes only the table's own primary key: a key made of a global secondary index's
    key attribute is refused, while the table key reads the item and Query on the index finds it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-getgsikey-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "member", "AttributeType": "S"},
            {"AttributeName": "handle", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "member", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "handle", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    _await_active(ddb, name)

    ddb.put_item(TableName=name, Item=_MEMBER)

    by_table_key = ddb.get_item(TableName=name, Key={"member": _MEMBER["member"]}, ConsistentRead=True)
    assert by_table_key.get("Item") == _MEMBER, (
        f"GetItem by the table key returned {by_table_key.get('Item')!r}, expected {_MEMBER!r}"
    )

    refused = _refusal(
        lambda: ddb.get_item(TableName=name, Key={"handle": _MEMBER["handle"]}, ConsistentRead=True)
    )
    assert refused == ("ValidationException", "The provided key element does not match the schema"), (
        f"GetItem keyed by the index attribute answered {refused!r}"
    )

    hits = _index_hits(ddb, name, _MEMBER["handle"]["S"])
    assert hits == [{"member": _MEMBER["member"], "handle": _MEMBER["handle"]}], (
        f"the keys-only index returned {hits!r}, expected only the table and index key attributes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
