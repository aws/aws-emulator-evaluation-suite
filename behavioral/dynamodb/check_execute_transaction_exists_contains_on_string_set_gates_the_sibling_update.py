"""execute-transaction-exists-contains-on-string-set-gates-the-sibling-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-exists-contains-on-string-set-gates-the-sibling-update"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _remove(ddb, name: str) -> None:
    """Delete table ``name``, then wait until it is gone; only not-found counts as done."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _wait_active(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        seen = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if seen == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the table was still {seen!r} at the deadline")
        time.sleep(2)


def _cancelled(call) -> dict:
    """The error response of ``call``; a commit fails the check, quoting what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the guarded transaction committed although it should not: {result!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An ExecuteTransaction EXISTS check whose WHERE uses contains() on a String Set lets the
    sibling UPDATE commit when the set holds the element, and cancels it when it does not.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.multiplestatements.transactions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.contains.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-etx-exists-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove(ddb, t))
    _wait_active(ddb, ctx, table)

    ddb.put_item(
        TableName=table, Item={"id": {"S": "policy"}, "labels": {"SS": ["approved", "public"]}}
    )
    ddb.put_item(TableName=table, Item={"id": {"S": "doc"}, "state": {"S": "draft"}})

    def guarded(label: str, state: str) -> list:
        return [
            {
                "Statement": f'EXISTS(SELECT * FROM "{table}" WHERE "id" = ? '
                f'AND contains("labels", ?))',
                "Parameters": [{"S": "policy"}, {"S": label}],
            },
            {
                "Statement": f'UPDATE "{table}" SET "state" = ? WHERE "id" = ?',
                "Parameters": [{"S": state}, {"S": "doc"}],
            },
        ]

    def doc_state():
        item = ddb.get_item(TableName=table, Key={"id": {"S": "doc"}}, ConsistentRead=True)
        return item.get("Item", {}).get("state")

    ddb.execute_transaction(TransactStatements=guarded("approved", "published"))
    first = doc_state()
    assert first == {"S": "published"}, (
        f"with 'approved' in the labels set the update left state at {first!r}"
    )

    response = _cancelled(
        lambda: ddb.execute_transaction(TransactStatements=guarded("approve", "withdrawn"))
    )
    err = response["Error"]
    expected = (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[ConditionalCheckFailed, None]",
    )
    got = (err.get("Code"), err.get("Message"))
    assert got == expected, f"a non-member label answered {got!r}, expected {expected!r}"
    reasons = [(r.get("Code"), r.get("Message")) for r in response.get("CancellationReasons", [])]
    assert reasons == [("ConditionalCheckFailed", "The conditional request failed"), ("None", None)], (
        f"cancellation reasons were {reasons!r}"
    )
    final = doc_state()
    assert final == {"S": "published"}, (
        f"the cancelled transaction still moved state to {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
