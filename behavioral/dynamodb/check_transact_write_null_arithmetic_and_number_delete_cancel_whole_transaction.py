"""transact-write-null-arithmetic-and-number-delete-cancel-whole-transaction."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-null-arithmetic-and-number-delete-cancel-whole-transaction"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _cancelled(call):
    """The (code, message, reasons) a refused TransactWriteItems answers; a success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("CancellationReasons")
    raise AssertionError(f"the transaction was expected to be cancelled but returned {result!r}")


def _discard_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In TransactWriteItems an Update doing arithmetic on a NULL attribute, or a set DELETE on a
    Number attribute, cancels the transaction with a ValidationError reason at its own index and
    applies no member; the same transaction with type-correct updates commits every member.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txtype-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _discard_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(_time_left(ctx) // 4))}
    )

    target = {"id": {"S": "typed"}}
    sibling = {"id": {"S": "sibling"}}
    seeded = {**target, "dial": {"NULL": True}, "count": {"N": "4"}, "marks": {"NS": ["1", "2"]}}
    ddb.put_item(TableName=table, Item=seeded)

    def _members(update_expr, values, names):
        put = {"Put": {"TableName": table, "Item": {**sibling, "note": {"S": "written"}}}}
        upd = {"Update": {"TableName": table, "Key": target, "UpdateExpression": update_expr,
                          "ExpressionAttributeValues": values, **names}}
        return [put, upd]

    bad_cases = (
        ("SET dial = dial + :one", {":one": {"N": "1"}}, {}),
        ("DELETE #c :gone", {":gone": {"NS": ["1"]}}, {"ExpressionAttributeNames": {"#c": "count"}}),
    )
    for expression, values, names in bad_cases:
        members = _members(expression, values, names)
        code, message, reasons = _cancelled(lambda m=members: ddb.transact_write_items(TransactItems=m))
        expected_msg = (
            "Transaction cancelled, please refer cancellation reasons for specific reasons "
            "[None, ValidationError]"
        )
        assert (code, message) == ("TransactionCanceledException", expected_msg), (
            f"a transaction with {expression!r} answered {(code, message)!r}, expected "
            f"('TransactionCanceledException', {expected_msg!r})"
        )
        assert reasons is not None and len(reasons) == 2, (
            f"{expression!r}: CancellationReasons is {reasons!r}, expected one per member (2)"
        )
        assert reasons[0] == {"Code": "None"}, (
            f"{expression!r}: the Put member's reason is {reasons[0]!r}, expected Code None"
        )
        assert reasons[1] == {"Code": "ValidationError", "Message": _WRONG_TYPE}, (
            f"{expression!r}: the Update member's reason is {reasons[1]!r}, expected "
            f"ValidationError with {_WRONG_TYPE!r}"
        )

        absent = ddb.get_item(TableName=table, Key=sibling, ConsistentRead=True)
        assert "Item" not in absent, (
            f"{expression!r}: the Put of the cancelled transaction was applied: {absent['Item']!r}"
        )
        kept = ddb.get_item(TableName=table, Key=target, ConsistentRead=True)["Item"]
        assert kept["dial"] == {"NULL": True} and kept["count"] == {"N": "4"} \
            and set(kept["marks"]["NS"]) == {"1", "2"}, (
                f"{expression!r}: the cancelled transaction changed the target item to {kept!r}"
            )

    # The legal neighbours in one transaction: arithmetic on the Number and DELETE on the set.
    ddb.transact_write_items(TransactItems=[
        {"Put": {"TableName": table, "Item": {**sibling, "note": {"S": "written"}}}},
        {"Update": {"TableName": table, "Key": target,
                    "UpdateExpression": "SET #c = #c + :one DELETE marks :gone",
                    "ExpressionAttributeNames": {"#c": "count"},
                    "ExpressionAttributeValues": {":one": {"N": "1"}, ":gone": {"NS": ["1"]}}}},
    ])
    written = ddb.get_item(TableName=table, Key=sibling, ConsistentRead=True).get("Item")
    assert written == {**sibling, "note": {"S": "written"}}, (
        f"the committed transaction's Put left {written!r}, expected the sibling item with note"
    )
    final = ddb.get_item(TableName=table, Key=target, ConsistentRead=True)["Item"]
    assert final == {**target, "dial": {"NULL": True}, "count": {"N": "5"}, "marks": {"NS": ["2"]}}, (
        f"the committed transaction left the target item as {final!r}, expected count 5, marks [2]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
