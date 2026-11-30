"""update-item-if-not-exists-binary-operand-keeps-stored-bytes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-binary-operand-keeps-stored-bytes"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_STORED = b"\x00\xffkept-bytes\x10"
_FALLBACK = b"\x7fdefault\x00"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-ine-bin-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    budget = max(30.0, min(240.0, _time_left(ctx) - 90.0))
    deadline = time.monotonic() + budget
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return name
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {status!r} for {budget:.0f}s, never ACTIVE")
        time.sleep(2)


def _stored(ddb, table: str, pk: str) -> dict:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item", {})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`SET b = if_not_exists(b, :v)` with a Binary operand keeps a stored Binary value byte for byte,
    even when the fallback is another type, and writes the fallback bytes where `b` is absent.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx, ddb)

    ddb.put_item(TableName=table, Item={"pk": {"S": "holder"}, "raw_bytes": {"B": _STORED}})

    kept = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "holder"}},
        UpdateExpression="SET raw_bytes = if_not_exists(raw_bytes, :fallback)",
        ExpressionAttributeValues={":fallback": {"B": _FALLBACK}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert kept.get("raw_bytes") == {"B": _STORED}, (
        f"if_not_exists on a present Binary returned raw_bytes={kept.get('raw_bytes')!r}, expected the stored bytes"
    )

    # The fallback's type is irrelevant while the path exists: the stored Binary still wins.
    other_type = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "holder"}},
        UpdateExpression="SET raw_bytes = if_not_exists(raw_bytes, :num)",
        ExpressionAttributeValues={":num": {"N": "7"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert other_type == {"raw_bytes": {"B": _STORED}}, (
        f"if_not_exists with a Number fallback over a stored Binary returned {other_type!r}, "
        "expected only raw_bytes with the stored bytes"
    )

    filled = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "holder"}},
        UpdateExpression="SET spare_bytes = if_not_exists(spare_bytes, :fallback)",
        ExpressionAttributeValues={":fallback": {"B": _FALLBACK}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert filled == {"spare_bytes": {"B": _FALLBACK}}, (
        f"if_not_exists on an absent attribute returned {filled!r}, expected spare_bytes with the fallback bytes"
    )

    created = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "fresh"}},
        UpdateExpression="SET raw_bytes = if_not_exists(raw_bytes, :fallback)",
        ExpressionAttributeValues={":fallback": {"B": _FALLBACK}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert created == {"pk": {"S": "fresh"}, "raw_bytes": {"B": _FALLBACK}}, (
        f"if_not_exists on an absent item created {created!r}, expected pk and the fallback bytes"
    )

    holder = _stored(ddb, table, "holder")
    assert holder == {"pk": {"S": "holder"}, "raw_bytes": {"B": _STORED}, "spare_bytes": {"B": _FALLBACK}}, (
        f"a consistent read of the updated item returned {holder!r}"
    )
    fresh = _stored(ddb, table, "fresh")
    assert fresh == {"pk": {"S": "fresh"}, "raw_bytes": {"B": _FALLBACK}}, (
        f"a consistent read of the item if_not_exists created returned {fresh!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
