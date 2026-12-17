"""execute-transaction-write-naming-absent-table-cancels-sibling-insert-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-write-naming-absent-table-cancels-sibling-insert-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]

_EXPECTED_CANCEL = (
    "TransactionCanceledException",
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[None, ResourceNotFound]",
)
_EXPECTED_REASONS = [
    {"Code": "None"},
    {"Code": "ResourceNotFound", "Message": "Requested resource not found"},
]


def _drop(ddb, table: str, budget_s: float) -> None:
    """Delete the table and poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table still listed {budget_s:.0f}s after its DeleteTable")
        time.sleep(2)


def _refusal(fn) -> dict:
    """The error response fn() is refused with; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the transaction was expected to be refused, but it committed: {out!r}")


def _insert(table: str, pk: str) -> dict:
    return {
        "Statement": f"INSERT INTO \"{table}\" VALUE {{'pk': ?, 'note': ?}}",
        "Parameters": [{"S": pk}, {"S": f"written-{pk}"}],
    }


def _stored(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL write transaction whose UPDATE names a table that does not exist is cancelled with
    a ResourceNotFound reason in that statement's slot, and its INSERT into a live table is not kept.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.multiplestatements.transactions.html
    """
    ddb = ctx.client("dynamodb")
    live = ctx.unique_name("sim2real-txabs-")
    never_created = ctx.unique_name("sim2real-txabs-none-")

    ddb.create_table(
        TableName=live,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=live: _drop(ddb, t, 120.0))
    ddb.get_waiter("table_exists").wait(TableName=live, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    # Positive control: the same INSERT shape commits on its own.
    ddb.execute_transaction(TransactStatements=[_insert(live, "control")])
    control = _stored(ddb, live, "control")
    assert control == {"pk": {"S": "control"}, "note": {"S": "written-control"}}, (
        f"the control transaction's item read back as {control!r}"
    )

    ghost_update = {
        "Statement": f"UPDATE \"{never_created}\" SET note = ? WHERE pk = ?",
        "Parameters": [{"S": "unreachable"}, {"S": "sibling"}],
    }
    response = _refusal(
        lambda: ddb.execute_transaction(TransactStatements=[_insert(live, "sibling"), ghost_update])
    )
    err = response["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == _EXPECTED_CANCEL, f"the transaction naming an absent table was refused with {got!r}"
    reasons = response.get("CancellationReasons")
    assert reasons == _EXPECTED_REASONS, (
        f"CancellationReasons were {reasons!r}, expected {_EXPECTED_REASONS!r}"
    )

    sibling = _stored(ddb, live, "sibling")
    assert sibling is None, f"the cancelled transaction's INSERT was kept: {sibling!r}"

    # Restore: without the statement on the absent table, the identical INSERT commits.
    ddb.execute_transaction(TransactStatements=[_insert(live, "sibling")])
    sibling = _stored(ddb, live, "sibling")
    assert sibling == {"pk": {"S": "sibling"}, "note": {"S": "written-sibling"}}, (
        f"the INSERT alone read back as {sibling!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
