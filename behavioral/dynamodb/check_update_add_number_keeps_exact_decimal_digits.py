"""update-add-number-keeps-exact-decimal-digits."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-add-number-keeps-exact-decimal-digits"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _open_table(ctx, ddb) -> str:
    """An on-demand table keyed by a string `id`, ACTIVE, its delete registered."""
    name = ctx.unique_name("sim2real-ledger-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, name))
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return name
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} still {status!r} when its wait ran out")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _add(ddb, table: str, key: dict, attr: str, amount: str) -> dict:
    out = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD #a :amt",
        ExpressionAttributeNames={"#a": attr},
        ExpressionAttributeValues={":amt": {"N": amount}},
        ReturnValues="UPDATED_NEW",
    )
    return out["Attributes"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ADD on a Number attribute is exact decimal arithmetic: 0.1 + 0.2 stores 0.3, a missing
    attribute starts from 0, and a 38-digit value gains 1 without losing a digit.
    """
    ddb = ctx.client("dynamodb")
    table = _open_table(ctx, ddb)
    key = {"id": {"S": "account-7"}}
    ddb.put_item(TableName=table, Item={**key, "balance": {"N": "0.1"}})

    after_first = _add(ddb, table, key, "balance", "0.2")
    assert after_first == {"balance": {"N": "0.3"}}, (
        f"ADD 0.2 to a stored 0.1 returned {after_first!r}, expected exactly 0.3"
    )

    after_refund = _add(ddb, table, key, "balance", "-0.30")
    assert after_refund == {"balance": {"N": "0"}}, (
        f"ADD -0.30 to a stored 0.3 returned {after_refund!r}, expected 0"
    )

    big = "9" * 37 + "8"
    seeded = _add(ddb, table, key, "counter", big)
    assert seeded == {"counter": {"N": big}}, (
        f"ADD {big} to an absent attribute returned {seeded!r}, expected it to start from 0"
    )
    bumped = _add(ddb, table, key, "counter", "1")
    assert bumped == {"counter": {"N": "9" * 38}}, (
        f"ADD 1 to the 38-digit {big} returned {bumped!r}, expected {'9' * 38}"
    )

    _add(ddb, table, key, "split", "1.50")
    halves = _add(ddb, table, key, "split", "1.50")
    assert halves == {"split": {"N": "3"}}, (
        f"ADD 1.50 twice to an absent attribute returned {halves!r}, expected 3"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {
        **key,
        "balance": {"N": "0"},
        "counter": {"N": "9" * 38},
        "split": {"N": "3"},
    }
    assert stored == expected, f"a consistent read returned {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
