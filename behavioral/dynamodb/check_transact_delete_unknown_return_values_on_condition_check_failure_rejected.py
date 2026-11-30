"""transact-delete-unknown-return-values-on-condition-check-failure-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-delete-unknown-return-values-on-condition-check-failure-rejected"
GROUP = "transaction-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message, error response) of the ClientError ``call`` raises; a success fails."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"], err.response
    raise AssertionError(f"the call was accepted but should have been refused: {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    """Delete the table once it is settled and wait until it is gone."""
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A transactional Delete whose ReturnValuesOnConditionCheckFailure is not ALL_OLD or NONE is
    refused and the item survives; ALL_OLD returns the item on a failed condition, then deletes it.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txrv-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"pk": {"S": "order-7"}}
    item = {**key, "qty": {"N": "3"}, "state": {"S": "open"}}
    ddb.put_item(TableName=table, Item=item)

    def delete_when(state: str, returns: str):
        return ddb.transact_write_items(TransactItems=[{"Delete": {
            "TableName": table,
            "Key": key,
            "ConditionExpression": "#s = :s",
            "ExpressionAttributeNames": {"#s": "state"},
            "ExpressionAttributeValues": {":s": {"S": state}},
            "ReturnValuesOnConditionCheckFailure": returns,
        }}])

    # ALL_NEW is a ReturnValue of other writes but not of a condition check failure.
    code, msg, _ = _refusal(lambda: delete_when("open", "ALL_NEW"))
    assert (code, msg) == (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at "
        "'transactItems.1.member.delete.returnValuesOnConditionCheckFailure' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    ), f"ReturnValuesOnConditionCheckFailure ALL_NEW answered {(code, msg)!r}"

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == item, f"after the refused delete the item reads {kept!r}, expected {item!r}"

    # Positive controls: ALL_OLD hands back the item when the condition fails ...
    code, msg, resp = _refusal(lambda: delete_when("closed", "ALL_OLD"))
    assert (code, msg) == (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[ConditionalCheckFailed]",
    ), f"a failed condition with ALL_OLD answered {(code, msg)!r}"
    reasons = resp.get("CancellationReasons")
    assert reasons and reasons[0].get("Code") == "ConditionalCheckFailed", (
        f"CancellationReasons were {reasons!r}"
    )
    assert reasons[0].get("Item") == item, f"ALL_OLD returned {reasons[0].get('Item')!r}, expected {item!r}"

    # ... and deletes it when the condition holds.
    delete_when("open", "ALL_OLD")
    gone = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in gone, f"the accepted delete left the item: {gone.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
