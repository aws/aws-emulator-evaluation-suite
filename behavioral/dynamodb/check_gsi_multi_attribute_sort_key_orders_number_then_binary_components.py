"""gsi-multi-attribute-sort-key-orders-number-then-binary-components."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gsi-multi-attribute-sort-key-orders-number-then-binary-components"
GROUP = "gsi"
SERVICES = ["dynamodb"]

_INDEX = "by-score-then-chunk"

# (pk, gsi partition, score, chunk): within one partition the index orders by score as a number,
# then by chunk as unsigned bytes.
_ROWS = [
    ("r-ten", "alpha", "10", b"\x01"),
    ("r-two-ff", "alpha", "2", b"\xff"),
    ("r-two-7f", "alpha", "2", b"\x7f"),
    ("r-minus-three", "alpha", "-3", b"\x80"),
    ("r-two-80", "alpha", "2", b"\x80"),
    ("r-other", "beta", "2", b"\x00"),
]
_ASCENDING = ["r-minus-three", "r-two-7f", "r-two-80", "r-two-ff", "r-ten"]


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only its not-found code means already gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _until(ctx, read, ok, *, cap_s: float = 180.0, every_s: float = 2.0):
    """Repeat ``read()`` until ``ok(value)``; raise with the last value when the bound is spent."""
    stop = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        left = ctx.time_left()
        if time.monotonic() >= stop or (left is not None and left <= every_s + 30):
            raise AssertionError(f"condition never held; last value {value!r}")
        time.sleep(every_s)


def _ids(page) -> list:
    return [it["pk"]["S"] for it in page["Items"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GSI sort key built from a Number and a Binary attribute orders items numerically on the
    first and by unsigned bytes on the second, reverses exactly when descending, and narrows by a
    BETWEEN on the second once the first is fixed by equality.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.DesignPattern.MultiAttributeKeys.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-msk-order-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "part", "AttributeType": "S"},
            {"AttributeName": "score", "AttributeType": "N"},
            {"AttributeName": "chunk", "AttributeType": "B"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [
                {"AttributeName": "part", "KeyType": "HASH"},
                {"AttributeName": "score", "KeyType": "RANGE"},
                {"AttributeName": "chunk", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for pk, part, score, blob in _ROWS:
        ddb.put_item(TableName=table, Item={
            "pk": {"S": pk}, "part": {"S": part}, "score": {"N": score}, "chunk": {"B": blob},
        })

    def query(**extra):
        return ddb.query(TableName=table, IndexName=_INDEX, **extra)

    whole = {"KeyConditionExpression": "part = :p", "ExpressionAttributeValues": {":p": {"S": "alpha"}}}
    up = _until(ctx, lambda: query(**whole), lambda r: len(r["Items"]) == len(_ASCENDING))
    assert _ids(up) == _ASCENDING, (
        f"ascending index order was {_ids(up)!r}, expected {_ASCENDING!r} (score numeric, chunk unsigned)"
    )

    down = query(ScanIndexForward=False, **whole)
    assert _ids(down) == list(reversed(_ASCENDING)), (
        f"descending index order was {_ids(down)!r}, expected {list(reversed(_ASCENDING))!r}"
    )

    narrowed = query(
        KeyConditionExpression="part = :p AND score = :s AND chunk BETWEEN :lo AND :hi",
        ExpressionAttributeValues={
            ":p": {"S": "alpha"}, ":s": {"N": "2"}, ":lo": {"B": b"\x7f"}, ":hi": {"B": b"\x80"},
        },
    )
    assert _ids(narrowed) == ["r-two-7f", "r-two-80"], (
        f"score = 2 AND chunk BETWEEN 0x7f AND 0x80 returned {_ids(narrowed)!r}, "
        f"expected ['r-two-7f', 'r-two-80']"
    )

    above = query(
        KeyConditionExpression="part = :p AND score > :s",
        ExpressionAttributeValues={":p": {"S": "alpha"}, ":s": {"N": "2"}},
    )
    assert _ids(above) == ["r-ten"], f"score > 2 returned {_ids(above)!r}, expected ['r-ten']"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
