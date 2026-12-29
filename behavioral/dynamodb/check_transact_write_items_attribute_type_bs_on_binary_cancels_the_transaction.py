"""transact-write-items-attribute-type-bs-on-binary-cancels-the-transaction."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-attribute-type-bs-on-binary-cancels-the-transaction"
GROUP = "transaction-conditions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _refused(fn) -> dict:
    """The error response ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the transaction was expected to be cancelled but returned {out!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Update guarded by attribute_type(path, 'BS') on a Binary attribute
    cancels the whole transaction with ConditionalCheckFailed; with 'B' both writes commit.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txbin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    scan = {"doc": {"S": "scan-0042"}, "page": {"B": b"\xff\xd8\x00\x10"}, "rev": {"N": "1"}}
    ddb.put_item(TableName=table, Item=scan)

    def bump(type_name: str):
        audit = {"doc": {"S": f"audit-{type_name}"}, "of": scan["doc"]}
        return ddb.transact_write_items(TransactItems=[
            {"Update": {
                "TableName": table,
                "Key": {"doc": scan["doc"]},
                "UpdateExpression": "SET #rev = #rev + :one",
                "ConditionExpression": "attribute_type(#page, :kind)",
                "ExpressionAttributeNames": {"#rev": "rev", "#page": "page"},
                "ExpressionAttributeValues": {":one": {"N": "1"}, ":kind": {"S": type_name}},
                "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
            }},
            {"Put": {"TableName": table, "Item": audit}},
        ])

    resp = _refused(lambda: bump("BS"))
    got = (resp["Error"]["Code"], resp["Error"]["Message"])
    assert got == (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[ConditionalCheckFailed, None]",
    ), f"attribute_type(page, 'BS') on a Binary answered {got!r}"
    reasons = resp.get("CancellationReasons")
    assert isinstance(reasons, list) and len(reasons) == 2, (
        f"expected one cancellation reason per action, got {reasons!r}"
    )
    assert [r.get("Code") for r in reasons] == ["ConditionalCheckFailed", "None"], (
        f"cancellation reason codes were {[r.get('Code') for r in reasons]!r}"
    )
    assert reasons[0].get("Item") == scan, (
        f"the failed Update reported the old item as {reasons[0].get('Item')!r}"
    )

    untouched = ddb.get_item(TableName=table, Key={"doc": scan["doc"]}, ConsistentRead=True)
    assert untouched.get("Item") == scan, f"the cancelled Update left {untouched.get('Item')!r}"
    no_audit = ddb.get_item(TableName=table, Key={"doc": {"S": "audit-BS"}}, ConsistentRead=True)
    assert "Item" not in no_audit, (
        f"the Put of a cancelled transaction was written: {no_audit.get('Item')!r}"
    )

    # The legal neighbour: 'B' names the Binary's own type, so both actions commit.
    bump("B")
    bumped = ddb.get_item(TableName=table, Key={"doc": scan["doc"]}, ConsistentRead=True)["Item"]
    assert bumped == {**scan, "rev": {"N": "2"}}, f"the committed Update left {bumped!r}"
    audit = ddb.get_item(TableName=table, Key={"doc": {"S": "audit-B"}}, ConsistentRead=True)
    assert audit.get("Item") == {"doc": {"S": "audit-B"}, "of": scan["doc"]}, (
        f"the committed Put reads {audit.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
