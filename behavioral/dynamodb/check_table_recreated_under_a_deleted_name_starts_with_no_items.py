"""table-recreated-under-a-deleted-name-starts-with-no-items."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-recreated-under-a-deleted-name-starts-with-no-items"
GROUP = "lifecycle"
SERVICES = ["dynamodb"]

_SHAPE = {
    "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
    "BillingMode": "PAY_PER_REQUEST",
    "Tags": [{"Key": "sim2real", "Value": CHECK}],
}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _budget(ctx, want_s: float) -> float:
    """``want_s``, cut down to what the runner still allows, minus a margin for the failure report."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 10.0))


def _remover(ddb, table: str):
    """Deletes ``table`` and waits until DescribeTable no longer finds it; other errors raise."""

    def remove() -> None:
        for attempt in range(6):
            try:
                ddb.delete_table(TableName=table)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                # A table still CREATING or DELETING refuses the delete; back off and look again.
                if code != "ResourceInUseException" or attempt == 5:
                    raise
            time.sleep(2 * 2 ** attempt)
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    return remove


def _active(ctx, ddb, table: str) -> dict:
    """Polls DescribeTable until the table is ACTIVE and returns its description; raises on expiry."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    seen = "UNSEEN"
    while True:
        try:
            desc = ddb.describe_table(TableName=table)["Table"]
            seen = desc["TableStatus"]
            if seen == "ACTIVE":
                return desc
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        assert time.monotonic() < deadline, f"table {table} last read {seen!r}, never ACTIVE"
        time.sleep(1)


def _gone(ctx, ddb, table: str) -> tuple:
    """Polls DescribeTable until it refuses the name; returns that refusal's (code, message)."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        try:
            seen = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        assert time.monotonic() < deadline, f"table {table} still read {seen!r} after the delete"
        time.sleep(1)


def _soon(fn):
    """fn(), resent with backoff while a table that just turned ACTIVE still answers not found."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(min(1.0 * 2 ** attempt, 8.0))


def _keys(ddb, table: str) -> set:
    pages = ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    return {item["pk"]["S"] for page in pages for item in page["Items"]}


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A table deleted with items in it and created again under the same name is a new, empty table:
    no old item reads back, and only what is written to the new table is there.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteTable.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rcnm-")

    ddb.create_table(TableName=table, **_SHAPE)
    ctx.on_cleanup(_remover(ddb, table))
    first_id = _active(ctx, ddb, table)["TableId"]
    assert _UUID.fullmatch(first_id), f"the first table's TableId is not a UUID: {first_id!r}"

    old = {"alpha", "beta", "gamma"}
    for pk in sorted(old):
        _soon(lambda pk=pk: ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "gen": {"S": "first"}}))
    assert _keys(ddb, table) == old, f"the first table held {sorted(_keys(ddb, table))!r}, expected {sorted(old)!r}"

    answered = ddb.delete_table(TableName=table)["TableDescription"]["TableStatus"]
    assert answered == "DELETING", f"DeleteTable answered TableStatus={answered!r}"
    code, message = _gone(ctx, ddb, table)
    assert code == "ResourceNotFoundException", f"DescribeTable of the deleted table answered code {code!r}"
    assert message.startswith("Requested resource not found") and message.endswith(" not found"), (
        f"DescribeTable of the deleted table answered message {message!r}"
    )

    ddb.create_table(TableName=table, **_SHAPE)
    ctx.on_cleanup(_remover(ddb, table))
    second = _active(ctx, ddb, table)
    assert _UUID.fullmatch(second["TableId"]), f"the new table's TableId is not a UUID: {second['TableId']!r}"
    assert second["TableId"] != first_id, "the table created again kept the deleted table's TableId"
    assert second["ItemCount"] == 0, f"the new table reports ItemCount={second['ItemCount']!r}"

    for pk in sorted(old):
        got = _soon(lambda pk=pk: ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True))
        assert "Item" not in got, f"item {pk!r} of the deleted table read back from the new one: {got['Item']!r}"

    fresh = {"pk": {"S": "delta"}, "gen": {"S": "second"}}
    _soon(lambda: ddb.put_item(TableName=table, Item=fresh))
    keys = _keys(ddb, table)
    assert keys == {"delta"}, f"a consistent Scan of the new table held {sorted(keys)!r}, expected ['delta']"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
