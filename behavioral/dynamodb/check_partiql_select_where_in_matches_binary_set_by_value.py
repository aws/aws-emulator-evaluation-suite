"""partiql-select-where-in-matches-binary-set-by-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-select-where-in-matches-binary-set-by-value"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _cleanup_table(ddb, name: str, budget_s: float) -> None:
    """Delete the table, then poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    cutoff = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > cutoff:
            raise AssertionError(f"{name!r} remained {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _select(ddb, table: str, first: dict, second: dict) -> list[str]:
    """Sort keys a PartiQL SELECT with `IN [?, ?]` on the set returns, over every page."""
    request = {
        "Statement": f'SELECT sk FROM "{table}" WHERE pk = ? AND tokens IN [?, ?]',
        "Parameters": [{"S": "lot"}, first, second],
        "ConsistentRead": True,
    }
    found: list[str] = []
    while True:
        page = ddb.execute_statement(**request)
        found.extend(item["sk"]["S"] for item in page["Items"])
        if not page.get("NextToken"):
            return sorted(found)
        request["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL SELECT `tokens IN [?, ?]` returns the item whose Binary Set equals a bound set in
    any member order, and not one holding a subset, a superset or a List of the same bytes.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.select.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqinbs-")
    budget = max(30.0, (ctx.time_left() or 300.0) - 60.0)
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _cleanup_table(ddb, t, budget))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    stored = {
        "two": {"BS": [b"\x10", b"\x20\x21"]},
        "one": {"BS": [b"\x10"]},
        "three": {"BS": [b"\x10", b"\x20\x21", b"\x30"]},
        "listed": {"L": [{"B": b"\x10"}, {"B": b"\x20\x21"}]},
    }
    for sk, value in stored.items():
        ddb.put_item(TableName=table, Item={"pk": {"S": "lot"}, "sk": {"S": sk}, "tokens": value})

    found = _select(ddb, table, {"BS": [b"\xee"]}, {"BS": [b"\x20\x21", b"\x10"]})
    assert found == ["two"], f"IN [unrelated, reordered pair] returned {found!r}, expected ['two']"

    found = _select(ddb, table, {"BS": [b"\x10"]}, {"BS": [b"\x30", b"\x10", b"\x20\x21"]})
    assert found == ["one", "three"], (
        f"IN [one-member set, three-member set] returned {found!r}, expected ['one', 'three']"
    )

    found = _select(ddb, table, {"BS": [b"\x20\x21"]}, {"BS": [b"\x10", b"\x20\x21", b"\x30", b"\x40"]})
    assert found == [], f"IN [non-equal subset, non-equal superset] returned {found!r}, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
