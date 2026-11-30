"""transact-write-condition-check-unknown-return-values-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-condition-check-unknown-return-values-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]


def _failure(call):
    """The ClientError ``call`` raises; a call that goes through fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was expected to fail but returned {reply!r}")


def _tolerating(undo, *absent_codes):
    """Cleanup that treats only ``absent_codes`` as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_it


def _drop(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _read(ddb, table: str, acct: str):
    return ddb.get_item(TableName=table, Key={"acct": {"S": acct}}, ConsistentRead=True).get("Item")


def _items(table: str, mode: str, required_tier: str) -> list:
    """A Put of a new row guarded by a ConditionCheck on the existing guard row."""
    return [
        {"Put": {"TableName": table, "Item": {"acct": {"S": "child"}, "tier": {"S": "silver"}}}},
        {
            "ConditionCheck": {
                "TableName": table,
                "Key": {"acct": {"S": "guard"}},
                "ConditionExpression": "tier = :t",
                "ExpressionAttributeValues": {":t": {"S": required_tier}},
                "ReturnValuesOnConditionCheckFailure": mode,
            }
        },
    ]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TransactWriteItems refuses a ConditionCheck ReturnValuesOnConditionCheckFailure outside
    ALL_OLD and NONE before any write; ALL_OLD returns the guard row when the condition fails.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-twcc-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_tolerating(lambda: _drop(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    guard = {"acct": {"S": "guard"}, "tier": {"S": "gold"}}
    ddb.put_item(TableName=table, Item=guard)

    # ALL_NEW is a legal ReturnValues for UpdateItem, but not for a ConditionCheck.
    exc = _failure(lambda: ddb.transact_write_items(TransactItems=_items(table, "ALL_NEW", "gold")))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    want = (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at "
        "'transactItems.2.member.conditionCheck.returnValuesOnConditionCheckFailure' failed to "
        "satisfy constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    )
    assert got == want, f"ReturnValuesOnConditionCheckFailure=ALL_NEW answered {got!r}, expected {want!r}"
    assert _read(ddb, table, "child") is None, "the refused transaction still wrote the Put row"

    exc = _failure(lambda: ddb.transact_write_items(TransactItems=_items(table, "ALL_OLD", "bronze")))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    want = (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    )
    assert got == want, f"a failing ALL_OLD condition answered {got!r}, expected {want!r}"
    reasons = exc.response["CancellationReasons"]
    assert [r["Code"] for r in reasons] == ["None", "ConditionalCheckFailed"], (
        f"cancellation reasons were {reasons!r}"
    )
    assert reasons[1].get("Item") == guard, (
        f"ALL_OLD returned {reasons[1].get('Item')!r} for the failed check, expected the guard row"
    )
    assert "Item" not in reasons[0], f"the Put's reason carried an item: {reasons[0]!r}"
    assert _read(ddb, table, "child") is None, "the cancelled transaction still wrote the Put row"

    ddb.transact_write_items(TransactItems=_items(table, "NONE", "gold"))
    child = _read(ddb, table, "child")
    assert child == {"acct": {"S": "child"}, "tier": {"S": "silver"}}, (
        f"the passing transaction stored {child!r}"
    )
    assert _read(ddb, table, "guard") == guard, "the ConditionCheck modified the guard row"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
