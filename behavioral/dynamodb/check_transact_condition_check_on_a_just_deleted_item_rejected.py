"""transact-condition-check-on-a-just-deleted-item-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-condition-check-on-a-just-deleted-item-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]


def _budget(ctx, want_s: float) -> float:
    """``want_s``, cut down to what the runner still allows, minus a margin for the failure report."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 10.0))


def _remover(ddb, table: str):
    """Deletes ``table`` and waits until DescribeTable no longer finds it; other errors raise."""

    def remove() -> None:
        for attempt in range(6):
            try:
                ddb.delete_table(TableName=table)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                # A table still CREATING refuses the delete; back off and send it again.
                if code != "ResourceInUseException" or attempt == 5:
                    raise
            time.sleep(2 * 2 ** attempt)
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    return remove


def _wait_active(ctx, ddb, table: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 180.0)
    seen = "UNSEEN"
    while True:
        try:
            seen = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if seen == "ACTIVE":
            return
        assert time.monotonic() < deadline, f"table {table} last read {seen!r}, never ACTIVE"
        time.sleep(1)


def _soon(fn):
    """fn(), resent with backoff while a table that just turned ACTIVE still answers not found."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(min(1.0 * 2 ** attempt, 8.0))


def _cancelled(fn) -> tuple:
    """The (code, message, reason codes and messages) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        reasons = [(r.get("Code"), r.get("Message")) for r in exc.response.get("CancellationReasons", [])]
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], reasons
    raise AssertionError(f"the transaction was expected to be cancelled, but it committed: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Right after DeleteItem, a consistent GetItem finds nothing and a transaction whose ConditionCheck
    needs that item is cancelled, leaving its sibling Put unapplied; with the item put back it commits.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-tcdl-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remover(ddb, table))
    _wait_active(ctx, ddb, table)

    account_key = {"pk": {"S": "account#7"}}
    ledger_key = {"pk": {"S": "ledger#7"}}
    _soon(lambda: ddb.put_item(TableName=table, Item={**account_key, "open": {"BOOL": True}}))
    held = ddb.get_item(TableName=table, Key=account_key, ConsistentRead=True)
    assert held.get("Item", {}).get("open") == {"BOOL": True}, f"the put item read back as {held!r}"

    ddb.delete_item(TableName=table, Key=account_key)
    after = ddb.get_item(TableName=table, Key=account_key, ConsistentRead=True)
    assert "Item" not in after, f"a consistent GetItem after DeleteItem still returned {after['Item']!r}"

    items = [
        {"Put": {"TableName": table, "Item": {**ledger_key, "entry": {"S": "credit"}}}},
        {"ConditionCheck": {"TableName": table, "Key": account_key, "ConditionExpression": "attribute_exists(pk)"}},
    ]
    code, message, reasons = _cancelled(lambda: ddb.transact_write_items(TransactItems=items))
    assert (code, message) == (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons [None, ConditionalCheckFailed]",
    ), f"the transaction was refused with {(code, message)!r}"
    assert reasons == [("None", None), ("ConditionalCheckFailed", "The conditional request failed")], (
        f"the cancellation reasons were {reasons!r}"
    )
    stray = ddb.get_item(TableName=table, Key=ledger_key, ConsistentRead=True)
    assert "Item" not in stray, f"the Put of the cancelled transaction was applied: {stray['Item']!r}"

    ddb.put_item(TableName=table, Item={**account_key, "open": {"BOOL": True}})
    ddb.transact_write_items(TransactItems=items)
    ledger = ddb.get_item(TableName=table, Key=ledger_key, ConsistentRead=True)
    assert ledger.get("Item", {}).get("entry") == {"S": "credit"}, (
        f"with the item put back the identical transaction left the ledger at {ledger!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
