"""batch-write-attribute-name-over-65535-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-write-attribute-name-over-65535-bytes-rejected'
GROUP = 'data-plane'
SERVICES = ['dynamodb']

_LIMIT_BYTES = 65535


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, but it was accepted: {result!r}")


def _put(table: str, *items: dict) -> dict:
    return {table: [{"PutRequest": {"Item": item}} for item in items]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A BatchWriteItem attribute name may be 65535 bytes of UTF-8 and is stored as written; one
    byte more refuses the whole batch, counted in bytes rather than characters, and writes nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddbattr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    at_limit = "n" * _LIMIT_BYTES
    accepted = ddb.batch_write_item(
        RequestItems=_put(table, {"pk": {"S": "at-limit"}, at_limit: {"S": "kept"}})
    )
    assert accepted["UnprocessedItems"] == {}, (
        f"the at-limit put came back unprocessed: {accepted['UnprocessedItems']!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "at-limit"}}, ConsistentRead=True)
    item = stored.get("Item")
    assert item is not None, "the item written with a 65535-byte attribute name is not readable"
    names = sorted(len(k.encode("utf-8")) for k in item)
    assert names == [2, _LIMIT_BYTES], f"stored attribute name sizes are {names!r}"
    assert item[at_limit] == {"S": "kept"}, f"the long attribute holds {item[at_limit]!r}"

    expected = (
        "ValidationException",
        f"Attribute name is too large, must be less than {_LIMIT_BYTES + 1} bytes",
    )
    one_over = "n" * (_LIMIT_BYTES + 1)
    got = _refusal(lambda: ddb.batch_write_item(
        RequestItems=_put(table, {"pk": {"S": "one-over"}, one_over: {"S": "dropped"}})
    ))
    assert got == expected, f"a 65536-byte attribute name was refused with {got!r}"

    # 32768 two-byte characters: under the limit in characters, one byte over it in bytes.
    wide = "é" * ((_LIMIT_BYTES + 1) // 2)
    got = _refusal(lambda: ddb.batch_write_item(RequestItems=_put(
        table,
        {"pk": {"S": "companion"}, "note": {"S": "legal"}},
        {"pk": {"S": "wide"}, wide: {"S": "dropped"}},
    )))
    assert got == expected, f"a 65536-byte name of 32768 characters was refused with {got!r}"

    for key in ("one-over", "companion", "wide"):
        left = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True)
        assert "Item" not in left, f"a refused batch still wrote item {key!r}: {left['Item']!r}"
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 1, f"the table holds {count} items after the refusals, expected only the 1 at the limit"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
