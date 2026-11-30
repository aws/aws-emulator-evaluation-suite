"""transact-update-return-values-on-condition-failure-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'transact-update-return-values-on-condition-failure-outside-enum-rejected'
GROUP = 'transactions'
SERVICES = ['dynamodb']


def _rejection(fn):
    """The ClientError ``fn`` raises; returning normally is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the transaction was accepted: {result!r}")


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A transactional Update whose ReturnValuesOnConditionCheckFailure is not ALL_OLD or NONE
    is refused without writing; ALL_OLD returns the stored item on a failed condition.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txrv-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"acct": {"S": "A-100"}}
    stored = {"acct": {"S": "A-100"}, "balance": {"N": "40"}}
    ddb.put_item(TableName=table, Item=stored)

    def debit(expected: str, on_failure: str):
        return ddb.transact_write_items(TransactItems=[{"Update": {
            "TableName": table,
            "Key": key,
            "UpdateExpression": "SET balance = :next",
            "ConditionExpression": "balance = :seen",
            "ExpressionAttributeValues": {":next": {"N": "25"}, ":seen": {"N": expected}},
            "ReturnValuesOnConditionCheckFailure": on_failure,
        }}])

    def balance() -> str:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["balance"]["N"]

    # The condition holds here, so only the enum value can stop the write.
    err = _rejection(lambda: debit("40", "ALL_NEW"))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at "
        "'transactItems.1.member.update.returnValuesOnConditionCheckFailure' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    ), f"ReturnValuesOnConditionCheckFailure=ALL_NEW was answered with {got!r}"
    assert balance() == "40", f"the refused transaction changed the balance to {balance()!r}"

    err = _rejection(lambda: debit("99", "ALL_OLD"))
    code = err.response["Error"]["Code"]
    reasons = err.response.get("CancellationReasons")
    assert code == "TransactionCanceledException", f"a failed condition gave {code!r}"
    assert err.response["Error"]["Message"] == (
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[ConditionalCheckFailed]"
    ), f"cancellation message was {err.response['Error']['Message']!r}"
    assert reasons == [{
        "Code": "ConditionalCheckFailed",
        "Message": "The conditional request failed",
        "Item": stored,
    }], f"ALL_OLD cancellation reasons were {reasons!r}"
    assert balance() == "40", f"the cancelled transaction changed the balance to {balance()!r}"

    debit("40", "ALL_OLD")
    assert balance() == "25", f"the accepted transaction left the balance at {balance()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
