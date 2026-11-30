"""execute-transaction-return-values-on-condition-failure-all-new-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'execute-transaction-return-values-on-condition-failure-all-new-rejected'
GROUP = 'partiql-transactions'
SERVICES = ['dynamodb']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> dict:
    """The error response ``fn`` raises; a success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _stored(ddb, table: str, sku: str):
    return ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A PartiQL transaction statement accepts only ALL_OLD or NONE as its condition-failure return:
    ALL_NEW refuses the whole transaction unapplied, while ALL_OLD hands back the stored item.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ptx-rv-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    original = {"sku": {"S": "widget"}, "stock": {"N": "4"}}
    ddb.put_item(TableName=table, Item=original)

    insert = {"Statement": f"INSERT INTO \"{table}\" VALUE {{'sku': 'gadget', 'stock': 1}}"}
    guarded = f"UPDATE \"{table}\" SET stock = 0 WHERE sku = 'widget' AND stock = 99"

    bad = _refused(lambda: ddb.execute_transaction(TransactStatements=[
        insert,
        {"Statement": guarded, "ReturnValuesOnConditionCheckFailure": "ALL_NEW"},
    ]))
    got = (bad["Error"]["Code"], bad["Error"]["Message"])
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at "
        "'transactStatements.2.member.returnValuesOnConditionCheckFailure' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    ), f"ALL_NEW on a transaction statement answered {got!r}"
    leaked = _stored(ddb, table, "gadget")
    assert leaked is None, f"the refused transaction still inserted {leaked!r}"

    cancelled = _refused(lambda: ddb.execute_transaction(TransactStatements=[
        insert,
        {"Statement": guarded, "ReturnValuesOnConditionCheckFailure": "ALL_OLD"},
    ]))
    got = (cancelled["Error"]["Code"], cancelled["Error"]["Message"])
    assert got == (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    ), f"the guarded transaction answered {got!r}"
    reasons = cancelled["CancellationReasons"]
    assert [r["Code"] for r in reasons] == ["None", "ConditionalCheckFailed"], (
        f"cancellation reason codes were {[r['Code'] for r in reasons]!r}"
    )
    assert reasons[1].get("Item") == original, (
        f"ALL_OLD returned {reasons[1].get('Item')!r}, expected the stored item {original!r}"
    )
    assert "Item" not in reasons[0], f"the statement that did not fail carried {reasons[0]!r}"

    after = (_stored(ddb, table, "gadget"), _stored(ddb, table, "widget"))
    assert after == (None, original), f"after the cancelled transaction the items read {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
