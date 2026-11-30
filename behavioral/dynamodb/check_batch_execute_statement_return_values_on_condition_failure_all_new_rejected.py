"""batch-execute-statement-return-values-on-condition-failure-all-new-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-execute-statement-return-values-on-condition-failure-all-new-rejected'
GROUP = 'partiql-batch'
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _stored(ddb, table: str, ref: str):
    return ddb.get_item(TableName=table, Key={"ref": {"S": ref}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A PartiQL batch statement takes only ALL_OLD or NONE as its condition-failure return: ALL_NEW
    refuses the whole batch unapplied; with ALL_OLD the failed statement returns the stored item.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pbatch-rv-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ref", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ref", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    original = {"ref": {"S": "order-a"}, "state": {"S": "open"}}
    ddb.put_item(TableName=table, Item=original)

    insert = {"Statement": f"INSERT INTO \"{table}\" VALUE {{'ref': 'order-b', 'state': 'new'}}"}
    guarded = f"UPDATE \"{table}\" SET state = 'shipped' WHERE ref = 'order-a' AND state = 'paid'"

    got = _refusal(lambda: ddb.batch_execute_statement(Statements=[
        insert,
        {"Statement": guarded, "ReturnValuesOnConditionCheckFailure": "ALL_NEW"},
    ]))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at "
        "'statements.2.member.returnValuesOnConditionCheckFailure' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    ), f"ALL_NEW on a batch statement answered {got!r}"
    leaked = _stored(ddb, table, "order-b")
    assert leaked is None, f"the refused batch still inserted {leaked!r}"

    responses = ddb.batch_execute_statement(Statements=[
        insert,
        {"Statement": guarded, "ReturnValuesOnConditionCheckFailure": "ALL_OLD"},
    ])["Responses"]
    assert len(responses) == 2, f"expected one response per statement, got {responses!r}"
    assert "Error" not in responses[0], f"the INSERT reported {responses[0]!r}"
    error = responses[1].get("Error")
    assert error is not None, f"the guarded UPDATE reported no error: {responses[1]!r}"
    got = (error.get("Code"), error.get("Message"), error.get("Item"))
    assert got == ("ConditionalCheckFailed", "The conditional request failed", original), (
        f"the failed condition reported {got!r}"
    )

    # A batch is not a transaction: the INSERT stands beside the failed UPDATE.
    after = (_stored(ddb, table, "order-b"), _stored(ddb, table, "order-a"))
    assert after == ({"ref": {"S": "order-b"}, "state": {"S": "new"}}, original), (
        f"after the batch the items read {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
