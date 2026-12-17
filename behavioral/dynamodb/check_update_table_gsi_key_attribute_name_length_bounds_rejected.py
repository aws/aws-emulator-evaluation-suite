"""update-table-gsi-key-attribute-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-gsi-key-attribute-name-length-bounds-rejected"
GROUP = "limits"
SERVICES = ["dynamodb"]

_ZONE = "zone"
_RANK_AT_LIMIT = "r" * 255
_RANK_OVER_LIMIT = "r" * 256
_RANK_WIDE_UTF8 = "é" * 128  # 128 characters, 256 bytes in UTF-8
# Backfilling a new index on a small table takes minutes on AWS.
_INDEX_WAIT_S = 1500


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the index create was expected to be refused, but AWS answered {answer!r}")


def _length_violation(value: str, position: int, bound: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at"
        f" 'globalSecondaryIndexUpdates.1.member.create.keySchema.{position}.member.attributeName'"
        f" failed to satisfy constraint: Member must have length {bound}"
    )


def _index_create(index: str, rank_name: str, defined_rank: str) -> dict:
    return {
        "AttributeDefinitions": [
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": _ZONE, "AttributeType": "S"},
            {"AttributeName": defined_rank, "AttributeType": "N"},
        ],
        "GlobalSecondaryIndexUpdates": [{"Create": {
            "IndexName": index,
            "KeySchema": [
                {"AttributeName": _ZONE, "KeyType": "HASH"},
                {"AttributeName": rank_name, "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "ALL"},
        }}],
    }


def _wait_settled(ddb, table: str, deadline: float) -> dict:
    """DescribeTable once the table and every index on it are ACTIVE."""
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        statuses = [desc["TableStatus"]] + [
            g["IndexStatus"] for g in desc.get("GlobalSecondaryIndexes", [])
        ]
        if all(s == "ACTIVE" for s in statuses):
            return desc
        assert time.monotonic() < deadline, f"table and indexes still {statuses!r} at the deadline"
        time.sleep(2)


def _drop(ddb, table: str, wait_s: float = _INDEX_WAIT_S) -> None:
    """Delete the table once no index on it is mid-change, which DeleteTable refuses."""
    deadline = time.monotonic() + wait_s
    try:
        while any(
            g["IndexStatus"] != "ACTIVE"
            for g in ddb.describe_table(TableName=table)["Table"].get("GlobalSecondaryIndexes", [])
        ):
            assert time.monotonic() < deadline, f"an index on {table} never settled before delete"
            time.sleep(2)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A new GSI's key attribute name may be 1 to 255 characters: 256 characters, 256 UTF-8 bytes
    or an empty name is refused and adds no index, while a 255-character sort key builds one that
    orders its items by that attribute.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    # The SDK refuses an empty name before sending it; the service's own answer is what is graded.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-behav-gsikey-")
    index = ctx.unique_name("by-zone-rank-")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(_INDEX_WAIT_S, max(60.0, left - 120.0))

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    _wait_settled(ddb, table, deadline)

    rows = {"crate-a": "30", "crate-b": "10", "crate-c": "20"}
    for pk, rank in rows.items():
        ddb.put_item(TableName=table, Item={
            "pk": {"S": pk}, _ZONE: {"S": "north"}, _RANK_AT_LIMIT: {"N": rank},
        })
    ddb.put_item(TableName=table, Item={"pk": {"S": "crate-x"}, _ZONE: {"S": "north"}})

    got = _refused(lambda: ddb.update_table(
        TableName=table, **_index_create(index, _RANK_OVER_LIMIT, _RANK_AT_LIMIT)
    ))
    want = ("ValidationException",
            _length_violation(_RANK_OVER_LIMIT, 2, "less than or equal to 255"))
    assert got == want, f"a 256-character sort key name gave {got!r}, expected {want!r}"

    got = _refused(lambda: raw.update_table(TableName=table, **_index_create(index, "", _RANK_AT_LIMIT)))
    want = ("ValidationException", _length_violation("", 2, "greater than or equal to 1"))
    assert got == want, f"an empty sort key name gave {got!r}, expected {want!r}"

    got = _refused(lambda: ddb.update_table(
        TableName=table, **_index_create(index, _RANK_WIDE_UTF8, _RANK_WIDE_UTF8)
    ))
    want = ("ValidationException",
            "Attribute name size has exceeded the maximum size (in utf-8 bytes) of 255")
    assert got == want, f"a 256-byte sort key name gave {got!r}, expected {want!r}"

    unchanged = _wait_settled(ddb, table, deadline)
    assert "GlobalSecondaryIndexes" not in unchanged, (
        f"refused creates left indexes {unchanged.get('GlobalSecondaryIndexes')!r}"
    )

    ddb.update_table(TableName=table, **_index_create(index, _RANK_AT_LIMIT, _RANK_AT_LIMIT))
    built = _wait_settled(ddb, table, deadline)
    schemas = [g["KeySchema"] for g in built.get("GlobalSecondaryIndexes", [])]
    assert schemas == [[
        {"AttributeName": _ZONE, "KeyType": "HASH"},
        {"AttributeName": _RANK_AT_LIMIT, "KeyType": "RANGE"},
    ]], f"the table's index key schemas are {schemas!r}"

    # An index backfills asynchronously; poll until every ranked item is readable through it.
    expected = ["crate-b", "crate-c", "crate-a"]
    while True:
        items = ddb.query(
            TableName=table, IndexName=index,
            KeyConditionExpression="#z = :z AND #r > :floor",
            ExpressionAttributeNames={"#z": _ZONE, "#r": _RANK_AT_LIMIT},
            ExpressionAttributeValues={":z": {"S": "north"}, ":floor": {"N": "0"}},
        )["Items"]
        order = [i["pk"]["S"] for i in items]
        if len(order) >= len(expected) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert order == expected, (
        f"the index returned {order!r}; expected the ranked items ascending by rank, {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
