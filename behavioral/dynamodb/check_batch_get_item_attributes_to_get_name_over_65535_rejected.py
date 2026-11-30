"""batch-get-item-attributes-to-get-name-over-65535-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-item-attributes-to-get-name-over-65535-rejected"
GROUP = "batch"
SERVICES = ["dynamodb"]

NAME_MAX = 65535


def _rejection(call):
    """``(code, message)`` the refused ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {out!r}")


def _unless_gone(undo, *gone):
    """Cleanup that returns on the ``gone`` codes and re-raises any other failure."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return act


def _delete_and_wait(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetItem projects an attribute whose name is exactly 65535 characters through
    AttributesToGet, and refuses a 65536-character name in that list.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bgatg-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_unless_gone(lambda: _delete_and_wait(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    widest = "w" * NAME_MAX
    stored = {"doc": {"S": "memo"}, widest: {"S": "kept"}, "other": {"N": "3"}}
    ddb.put_item(TableName=table, Item=stored)

    key = [{"doc": {"S": "memo"}}]
    reply = ddb.batch_get_item(
        RequestItems={table: {"Keys": key, "AttributesToGet": [widest], "ConsistentRead": True}}
    )
    rows = reply["Responses"][table]
    assert rows == [{widest: {"S": "kept"}}], (
        f"projecting the {NAME_MAX}-char name returned {len(rows)} row(s) with attribute name "
        f"lengths {[sorted(len(n) for n in r) for r in rows]!r}, expected one row of only that name"
    )
    assert reply["UnprocessedKeys"] == {}, f"keys left unprocessed: {reply['UnprocessedKeys']!r}"

    too_wide = widest + "w"
    got = _rejection(
        lambda: ddb.batch_get_item(
            RequestItems={table: {"Keys": key, "AttributesToGet": [too_wide], "ConsistentRead": True}}
        )
    )
    want = (
        "ValidationException",
        f"Attribute name is too large, must be less than {NAME_MAX + 1} bytes",
    )
    assert got == want, (
        f"a {NAME_MAX + 1}-char AttributesToGet name answered {got[0]!r} {got[1][:200]!r}, "
        f"expected {want!r}"
    )

    whole = ddb.get_item(TableName=table, Key=key[0], ConsistentRead=True).get("Item")
    assert whole == stored, "the item changed across the reads"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
